#!/usr/bin/env python3
"""Run the startup check of the ext4 volume on real filesystem images.

It reads /hello.txt from the superblock on and overwrites it in place.
"""
import ctypes as c
import shutil
import struct
import subprocess
import tempfile
import unittest

from test_ext4_writeback import BLOCK, SUPER, Image, crc32c
import rust_harness

OLD = b"Hello from the Project Assembly ext4 test image."
NEW = b"Overwritten in place by the Project Assembly OS."
RECORDS = {
    "ext4_block_size": c.c_uint32, "ext4_block_count": c.c_uint64,
    "ext4_inode_count": c.c_uint32, "ext4_dirent_has_filetype": c.c_uint32,
    "ext4_checksum_type": c.c_uint8, "ext4_checksum_seed": c.c_uint32,
    "ext4_inode_reader": c.c_ubyte * 56, "ext4_root_mode": c.c_uint32,
    "ext4_host_disk": c.c_uint64, "ext4_host_disk_blocks": c.c_uint64,
    "ext4_host_disk_budget": c.c_uint64, "ext4_host_disk_writes": c.c_uint64 * 64,
    "ext4_host_disk_write_count": c.c_uint64,
}


class BootTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.lib = rust_harness.load()
        if cls.lib is None:
            raise unittest.SkipTest("x86-64 Linux Rust host harness is unavailable")
        for call in (cls.lib.ext4_boot_read, cls.lib.ext4_boot_rewrite):
            call.argtypes, call.restype = [c.c_void_p, c.c_uint64, c.c_void_p], c.c_uint32

    def setUp(self):
        self.records = {}
        for name, kind in RECORDS.items():
            data = kind.in_dll(self.lib, name)
            start, length = c.addressof(data), c.sizeof(data)
            self.addCleanup(c.memmove, start, c.string_at(start, length), length)
            c.memset(start, 0, length)
            self.records[name] = data
        self.image, self.readable = Image(), None
        self.extent = self.image.get("<I", self.image.inode + 0x28 + 20)

    def value(self, name):
        return self.records[name].value

    def call(self, function, sectors=None):
        data = self.image.data
        self.disk = (c.c_ubyte * len(data)).from_buffer(data)
        self.records["ext4_host_disk"].value = c.addressof(self.disk)
        self.records["ext4_host_disk_blocks"].value = self.readable or len(data) // BLOCK
        superblock = c.create_string_buffer(bytes(data[SUPER:SUPER + 1024]), 1024)
        text = c.create_string_buffer(b"\xff" * 64, 64)
        status = function(superblock, len(data) // 512 if sectors is None else sectors, text)
        return status, text

    def read(self, sectors=None):
        return self.call(self.lib.ext4_boot_read, sectors)

    def fails(self, stage, sectors=None):
        self.assertEqual(hex(self.read(sectors)[0]), hex(0xE400 + stage))
        # Nothing was found, so nothing may be overwritten.
        self.records["ext4_host_disk_budget"].value = 1
        self.assertEqual(self.call(self.lib.ext4_boot_rewrite)[0], 1)
        self.assertEqual(self.value("ext4_host_disk_write_count"), 0)

    def root_directory(self):
        inode = self.image.table * BLOCK + 256
        return inode, self.image.get("<I", inode + 0x28 + 20) * BLOCK

    def test_read_publishes_the_volume(self):
        status, text = self.read()
        self.assertEqual((status, text.value, text.raw[len(OLD):]), (0, OLD, bytes(64 - len(OLD))))
        image = self.image
        blocks, inodes = len(image.data) // BLOCK, image.get("<I", SUPER)
        self.assertEqual(
            [self.value(name) for name in ("ext4_block_size", "ext4_block_count", "ext4_inode_count",
                                           "ext4_dirent_has_filetype", "ext4_checksum_type")],
            [BLOCK, blocks, inodes, 1, 1])
        self.assertEqual(self.value("ext4_checksum_seed"),
                         crc32c(0xFFFFFFFF, image.data[SUPER + 0x68:SUPER + 0x78]))
        self.assertEqual(self.value("ext4_root_mode"), image.get("<H", image.table * BLOCK + 256))
        reader = struct.unpack_from("<QQQQIIIII", self.records["ext4_inode_reader"])
        self.assertEqual(reader[:3], (blocks, 1, 1))
        self.assertEqual(reader[4:], (inodes, image.get("<I", SUPER + 0x28), BLOCK, 256,
                                      image.get("<H", SUPER + 0xFE)))

    @unittest.skipUnless(shutil.which("e2fsck"), "e2fsprogs is unavailable")
    def test_rewrite_changes_only_the_file_block(self):
        before = bytes(self.image.data)
        self.assertEqual(self.read()[0], 0)
        self.records["ext4_host_disk_budget"].value = 1
        status, text = self.call(self.lib.ext4_boot_rewrite)
        self.assertEqual((status, text.value), (0, NEW))
        self.assertEqual(self.value("ext4_host_disk_write_count"), 1)
        at = self.extent * BLOCK
        expected = before[:at] + NEW + b"\n" + before[at + len(NEW) + 1:]
        self.assertEqual(bytes(self.image.data), expected)
        self.assertEqual(self.read()[1].value, NEW)
        with tempfile.NamedTemporaryFile(prefix="assembly-boot-") as disk:
            disk.write(expected)
            disk.flush()
            check = subprocess.run(["e2fsck", "-fn", disk.name], capture_output=True, timeout=60)
        self.assertEqual(check.returncode, 0, check.stdout.decode(errors="replace"))

    def test_rewrite_needs_the_same_size_and_a_working_device(self):
        self.assertEqual(self.read()[0], 0)
        self.assertEqual(self.call(self.lib.ext4_boot_rewrite)[0], 1)  # The write fails.
        self.image.put("<I", self.image.inode + 4, len(NEW))
        self.assertEqual(self.read()[0], 0)
        self.records["ext4_host_disk_budget"].value = 1
        self.assertEqual(self.call(self.lib.ext4_boot_rewrite)[0], 1)
        self.assertEqual(self.value("ext4_host_disk_write_count"), 0)

    def test_text_is_bounded_and_loses_one_newline(self):
        at = self.extent * BLOCK
        for contents, text in ((b"", b""), (b"\n", b""), (b"a\n\n", b"a\n"), (b"x" * 63, b"x" * 63),
                               (b"y" * 200, b"y" * 63), (b"z" * 62 + b"\nz", b"z" * 62)):
            with self.subTest(size=len(contents)):
                self.image.data[at:at + len(contents)] = contents
                self.image.put("<I", self.image.inode + 4, len(contents))
                status, actual = self.read()
                self.assertEqual((status, actual.raw), (0, text.ljust(64, b"\0")))

    def test_each_step_has_its_own_failure(self):
        image = self.image
        root, directory = self.root_directory()
        name = image.data.index(b"hello.txt", directory, directory + BLOCK)
        changes = (
            (1, "<I", SUPER + 0x60, 0),                         # no extents
            (3, "<I", BLOCK + 8, 0),                            # no inode table
            (4, "<H", root, 0o100644),                          # the root is a file
            (4, "<I", root + 0x20, 0xC0000),                    # huge-file blocks, not enabled
            (4, "<I", root + 0x28 + 20, len(image.data) // BLOCK),  # block out of range
            (6, "<B", name, ord("j")),                          # another name
            (6, "<H", directory + 4, 7),                        # broken directory record
            (6, "<I", name - 8, 1 << 30),                       # inode out of range
            (8, "<H", image.inode, 0o040755),                   # the file is a directory
            (8, "<I", image.inode + 0x20, 0xC0000),
            (8, "<I", image.inode + 4, BLOCK + 1),              # more than one block
            (8, "<I", image.inode + 0x6C, 1),
            (8, "<H", image.inode + 0x28 + 2, 0),               # a hole
        )
        self.image.put("<I", SUPER + 0x64, image.get("<I", SUPER + 0x64) & ~8)
        for stage, form, offset, value in changes:
            with self.subTest(stage=stage, offset=offset):
                old = image.get(form, offset)
                self.assertNotEqual(old, value)
                image.put(form, offset, value)
                self.fails(stage)
                image.put(form, offset, old)
                self.assertEqual(self.read()[0], 0)

    def test_device_errors_name_the_failed_read(self):
        # Move the directory between the inode table and the file, so that the
        # order of the blocks is the order of the reads.
        root, old = self.root_directory()
        directory, data = self.image.table + 100, self.image.data
        self.assertLess(directory, self.extent)
        data[directory * BLOCK:(directory + 1) * BLOCK] = data[old:old + BLOCK]
        self.image.put("<I", root + 0x28 + 20, directory)
        self.assertEqual(self.read()[0], 0)
        for stage, block in ((2, 1), (3, self.image.table), (5, directory), (9, self.extent)):
            with self.subTest(stage=stage):
                self.readable = block  # This block and all later ones fail.
                self.fails(stage)

    def test_volume_must_fit_its_device(self):
        sectors = self.image.get("<I", SUPER + 4) * 8
        self.assertEqual(self.read(sectors)[0], 0)
        self.fails(1, sectors - 1)
        self.assertEqual(self.value("ext4_root_mode"), 0)


if __name__ == "__main__":
    unittest.main()
