#!/usr/bin/env python3
"""Write the ext4 snapshot back to real filesystem images with the kernel's code.

e2fsprogs judges the result: every image must pass e2fsck, and debugfs must
read back the bytes of the snapshot.
"""
import ctypes as c
import gzip
from pathlib import Path
import shutil
import struct
import subprocess
import tempfile
import unittest

from test_ext4_namespace import HEADER, ROW, TIMES, SnapshotIOFixture

FIXTURE = Path(__file__).resolve().parent / "fixtures" / "nvme-ext4.img.gz"
BLOCK = 4096
SUPER, GROUP = 1024, BLOCK
INODE, INODE_BYTES = 12, 256  # /hello.txt
DATA, MODE, OWNER, TIME, CHANGE_TIME, DATA_TIME = 1, 2, 4, 8, 16, 32
WRITTEN = DATA | DATA_TIME
EMPTY_ROOT = struct.pack("<HHHHI", 0xF30A, 0, 4, 0, 0) + bytes(48)

CRC_TABLE = []
for _value in range(256):
    for _ in range(8):
        _value = (_value >> 1) ^ (0x82F63B78 if _value & 1 else 0)
    CRC_TABLE.append(_value)


def crc32c(state, data):
    for byte in data:
        state = (state >> 8) ^ CRC_TABLE[(state ^ byte) & 0xFF]
    return state


class Image:
    """A mutable copy of the checked-in single-group filesystem."""

    def __init__(self):
        self.data = bytearray(gzip.decompress(FIXTURE.read_bytes()))
        self.seed = crc32c(0xFFFFFFFF, self.data[SUPER + 0x68:SUPER + 0x78])
        self.bitmap = self.get("<I", GROUP)
        self.table = self.get("<I", GROUP + 8)
        self.inode = self.table * BLOCK + (INODE - 1) * INODE_BYTES
        self.inode_seed = crc32c(self.seed, struct.pack("<I", INODE)
                                 + self.data[self.inode + 0x64:self.inode + 0x68])

    def get(self, form, offset):
        return struct.unpack_from(form, self.data, offset)[0]

    def put(self, form, offset, *values):
        struct.pack_into(form, self.data, offset, *values)

    @property
    def free(self):
        return self.get("<I", SUPER + 0x0C)

    def used(self, block):
        return bool(self.data[self.bitmap * BLOCK + block // 8] >> (block % 8) & 1)

    def seal(self):
        """Refresh the checksums of the inode and the allocation metadata."""
        for offset in (0x7C, 0x82):
            self.put("<H", self.inode + offset, 0)
        total = crc32c(self.inode_seed, self.data[self.inode:self.inode + INODE_BYTES])
        self.put("<H", self.inode + 0x7C, total & 0xFFFF)
        self.put("<H", self.inode + 0x82, total >> 16)
        bits = self.get("<I", SUPER + 0x20) // 8
        total = crc32c(self.seed, self.data[self.bitmap * BLOCK:self.bitmap * BLOCK + bits])
        self.put("<H", GROUP + 0x18, total & 0xFFFF)
        self.put("<H", GROUP + 0x38, total >> 16)
        self.put("<H", GROUP + 0x1E, 0)
        total = crc32c(crc32c(self.seed, bytes(4)), self.data[GROUP:GROUP + 64])
        self.put("<H", GROUP + 0x1E, total & 0xFFFF)
        self.put("<I", SUPER + 0x3FC, crc32c(0xFFFFFFFF, self.data[SUPER:SUPER + 0x3FC]))

    def allocate(self, count):
        total = self.get("<I", SUPER + 4)
        chosen = [block for block in range(2, total) if not self.used(block)][:count]
        for block in chosen:
            self.data[self.bitmap * BLOCK + block // 8] |= 1 << (block % 8)
        self.put("<I", SUPER + 0x0C, self.free - count)
        self.put("<H", GROUP + 0x0C, self.get("<H", GROUP + 0x0C) - count)
        return chosen

    def node(self, depth, entries):
        block, = self.allocate(1)
        page = bytearray(BLOCK)
        struct.pack_into("<HHHHI", page, 0, 0xF30A, len(entries), 340, depth, 0)
        page[12:12 + 12 * len(entries)] = b"".join(entries)
        struct.pack_into("<I", page, 4092, crc32c(self.inode_seed, page[:4092]))
        self.data[block * BLOCK:(block + 1) * BLOCK] = page
        return block

    def grow_tree(self, parents, depth):
        """Give the file one-block extents at the logical blocks listed for
        each leaf of each parent, after its existing block zero."""
        first = self.get("<I", self.inode + 0x28 + 20)
        size, sectors, roots = 0, 0, []
        for leaves in parents:
            indexes = []
            for leaf in leaves:
                blocks = self.allocate(len(leaf) - (0 in leaf))
                if 0 in leaf:
                    blocks.insert(0, first)
                for logical, block in zip(leaf, blocks):
                    self.data[block * BLOCK:(block + 1) * BLOCK] = pattern(logical)
                extents = [struct.pack("<IHHI", logical, 1, 0, block)
                           for logical, block in zip(leaf, blocks)]
                indexes.append(struct.pack("<IIHH", leaf[0], self.node(0, extents), 0, 0))
                size, sectors = leaf[-1] + 1, sectors + 8 * (len(leaf) + 1)
            if depth == 1:
                roots += indexes
            else:
                roots.append(struct.pack("<IIHH", leaves[0][0], self.node(1, indexes), 0, 0))
                sectors += 8
        root = struct.pack("<HHHHI", 0xF30A, len(roots), 4, depth, 0) + b"".join(roots)
        self.data[self.inode + 0x28:self.inode + 0x28 + 60] = root.ljust(60, b"\0")
        self.put("<I", self.inode + 4, size * BLOCK)
        self.put("<I", self.inode + 0x1C, sectors)
        self.seal()


def pattern(logical):
    return struct.pack("<I", logical + 1) * (BLOCK // 4)


@unittest.skipUnless(shutil.which("e2fsck") and shutil.which("debugfs"), "e2fsprogs is unavailable")
class WritebackTests(SnapshotIOFixture):
    @classmethod
    def setUpClass(cls):
        super().setUpClass()
        cls.sync = cls.lib.ext4_snapshot_sync
        cls.sync.argtypes, cls.sync.restype = [], c.c_int64

    def setUp(self):
        super().setUp()
        self.failed = self.record(c.c_uint8, "ext4_writeback_failed")
        self.block_size = self.record(c.c_uint32, "ext4_block_size")
        self.block_count = self.record(c.c_uint64, "ext4_block_count")
        self.record(c.c_uint8, "ext4_checksum_type").value = 1
        self.crc = self.record(c.c_uint32, "ext4_checksum_seed")
        self.reader = self.record(c.c_ubyte * 56, "ext4_inode_reader")
        self.device = self.record(c.c_uint64, "ext4_host_disk")
        self.device_blocks = self.record(c.c_uint64, "ext4_host_disk_blocks")
        self.budget = self.record(c.c_uint64, "ext4_host_disk_budget")
        self.write_log = self.record(c.c_uint64 * 64, "ext4_host_disk_writes")
        self.write_count = self.record(c.c_uint64, "ext4_host_disk_write_count")
        work = tempfile.TemporaryDirectory(prefix="assembly-writeback-")
        self.addCleanup(work.cleanup)
        self.path = Path(work.name) / "disk.img"

    def mount(self, image):
        """Load the file of `image` into row 1, as a clean materialized row."""
        self.image = image
        self.disk = (c.c_ubyte * len(image.data)).from_buffer(image.data)
        self.device.value = c.addressof(self.disk)
        self.device_blocks.value = self.block_count.value = blocks = len(image.data) // BLOCK
        self.block_size.value, self.crc.value = BLOCK, image.seed
        self.budget.value, self.failed.value = 1 << 32, 0
        inodes, per_group = image.get("<I", SUPER), image.get("<I", SUPER + 0x28)
        struct.pack_into("<QQQQIIIIII", self.reader, 0, blocks, 1, 0, 0, inodes, per_group,
                         BLOCK, INODE_BYTES, 64, 0)
        HEADER.pack_into(self.ns, 0, self.base, 1024 * BLOCK, 1024 * BLOCK, BLOCK, inodes, 1,
                         image.get("<I", SUPER + 0x64), 0, 0, 2, INODE_BYTES)
        size = image.get("<I", image.inode + 4)
        ROW.pack_into(self.ns, HEADER.size, 2, 0o040755, 0, 0, 2, BLOCK, 8, 0,
                      self.row - ROW.size, 0, 2, 1)
        ROW.pack_into(self.ns, HEADER.size + ROW.size, INODE, image.get("<H", image.inode),
                      0, 0, 1, size, image.get("<I", image.inode + 0x1C), self.base,
                      self.row - ROW.size, 0, 1, 1)
        self.size = c.c_uint32.from_address(self.row + 20)
        self.stamps(*(stamp for offset in (8, 16, 12)
                      for stamp in (image.get("<I", image.inode + offset), 0)))
        contents = self.read_file()
        self.assertEqual(len(contents), size)
        c.memset(self.base, 0, 1024 * BLOCK)
        c.memmove(self.base, contents, size)

    def stamps(self, *values):
        TIMES.pack_into(self.ns, HEADER.size + 128 * ROW.size + TIMES.size, *values)

    def tool(self, *command):
        self.path.write_bytes(self.image.data)
        return subprocess.run([*command, str(self.path)], capture_output=True, timeout=60)

    def read_file(self):
        # -c ignores the allocation bitmaps, which an interrupted write can damage.
        return self.tool("debugfs", "-c", "-R", "cat /hello.txt").stdout

    def write(self, logical):
        """Fill one block of the snapshot file, growing it if needed."""
        c.memmove(self.base + logical * BLOCK, pattern(logical), BLOCK)
        self.size.value = max(self.size.value, (logical + 1) * BLOCK)

    def truncate(self, size):
        c.memset(self.base + size, 0, self.size.value - size)
        self.size.value = size

    def writeback(self, flags=WRITTEN):
        """Sync a dirty file and return the written blocks, in order."""
        self.dirty[1], self.state.value, self.write_count.value = flags, 2, 0
        self.assertEqual(self.sync(), 0)
        self.assertEqual((self.state.value, self.failed.value, self.dirty[1]), (0, 0, 0))
        check = self.tool("e2fsck", "-fn")
        self.assertEqual(check.returncode, 0, check.stdout.decode(errors="replace"))
        self.assertEqual(self.read_file(), c.string_at(self.base, self.size.value))
        self.assertEqual(c.c_uint64.from_address(self.row + 24).value,
                         self.image.get("<I", self.image.inode + 0x1C))
        return list(self.write_log[:min(self.write_count.value, 64)])

    def root(self):
        start = self.image.inode + 0x28
        return bytes(self.image.data[start:start + 60])

    def shape(self):
        """Entries and depth of the inline root."""
        return struct.unpack_from("<HxxH", self.root(), 2)

    def inode_block(self):
        return self.image.inode // BLOCK

    def release_everything(self, held):
        """Truncate to nothing: only the metadata blocks stay in use."""
        self.truncate(0)
        self.writeback()
        self.assertEqual((self.root(), self.image.free), (EMPTY_ROOT, held))
        self.assertEqual(self.image.get("<I", self.image.inode + 0x1C), 0)

    def test_data_in_place_keeps_bytes_past_the_end(self):
        image = Image()
        block = image.get("<I", image.inode + 0x28 + 20)
        size = image.get("<I", image.inode + 4)
        self.assertLess(size, BLOCK)
        image.data[block * BLOCK + size:(block + 1) * BLOCK] = b"\xAA" * (BLOCK - size)
        self.mount(image)
        c.memmove(self.base, b"changed", 7)
        self.assertEqual(self.writeback(DATA), [block])
        self.assertEqual(image.data[block * BLOCK + size:(block + 1) * BLOCK],
                         b"\xAA" * (BLOCK - size))
        self.assertEqual(self.sync(), 0)  # A clean snapshot writes nothing.
        self.assertEqual(self.write_count.value, 1)

    def test_metadata_changes_only_the_inode(self):
        image = Image()
        self.mount(image)
        struct.pack_into("<III", self.ns, HEADER.size + ROW.size + 4, 0o100640, 0x12345, 0x6789A)
        self.stamps(-1, 1, 0x1_0000_0002, 999_999_999, 0x3_7FFF_FFFF, 7)
        self.assertEqual(self.writeback(MODE | OWNER | TIME), [self.inode_block()])
        at = image.inode
        self.assertEqual(struct.unpack_from("<HH", image.data, at), (0o100640, 0x2345))
        self.assertEqual((image.get("<H", at + 0x18), *struct.unpack_from("<HH", image.data, at + 0x78)),
                         (0x789A, 1, 6))
        self.assertEqual(struct.unpack_from("<III", image.data, at + 8),
                         (0xFFFFFFFF, 0x7FFFFFFF, 2))
        self.assertEqual(struct.unpack_from("<III", image.data, at + 0x84),
                         (7 << 2 | 3, 999_999_999 << 2 | 1, 1 << 2))
        self.stamps(0x3_8000_0000, 0, 0, 0, 0, 0)  # Not representable on disk.
        self.dirty[1], self.state.value = TIME, 2
        before = bytes(image.data)
        self.assertEqual((self.sync(), self.state.value, self.failed.value), (-95, 1, 0))
        self.assertEqual(bytes(image.data), before)

    def test_blocks_are_published_before_and_released_after_the_inode(self):
        image = Image()
        held = image.free + 1
        self.mount(image)
        first = image.get("<I", image.inode + 0x28 + 20)
        self.write(0)
        self.write(3)
        written = self.writeback()
        self.assertEqual(self.shape(), (2, 0))
        added = image.get("<I", image.inode + 0x28 + 32)
        self.assertEqual(written, [first, added, image.bitmap, 1, 0, self.inode_block()])
        self.assertEqual(image.free, held - 2)
        # The kept part of a shorter file is cleared past its new end.
        self.truncate(100)
        self.assertEqual(self.writeback(),
                         [first, self.inode_block(), image.bitmap, 1, 0])
        self.assertEqual(image.data[first * BLOCK + 100:(first + 1) * BLOCK], bytes(BLOCK - 100))
        self.assertFalse(image.used(added))
        self.release_everything(held)

    def test_sparse_file_grows_an_external_leaf_and_then_a_second(self):
        image = Image()
        held = image.free + 1
        self.mount(image)
        for logical in range(0, 680, 2):
            self.write(logical)
        self.writeback()
        self.assertEqual((self.shape(), image.free), ((1, 1), held - 340 - 1))
        for logical in range(680, 1024, 2):
            self.write(logical)
        self.writeback()
        self.assertEqual((self.shape(), image.free), ((2, 1), held - 512 - 2))
        self.truncate(4 * BLOCK + 100)  # Drop the second leaf, shorten the first.
        self.writeback()
        self.assertEqual((self.shape(), image.free), ((1, 1), held - 3 - 1))
        self.release_everything(held)

    def test_full_index_nodes_gain_a_parent_or_a_sibling(self):
        run = list(range(400, 1020, 2))
        singles = [[logical] for logical in range(339)]
        full = [list(range(339, 1019, 2))]
        cases = {
            # name: (parents, depth, root before, root after, new nodes)
            "room in the root": ([[[0], full[0]]], 1, (2, 1), (3, 1), 1),
            "full root": ([[[0], [1], [2], full[0]]], 1, (4, 1), (1, 2), 2),
            "room in the parent": ([[[0], [1]], [[2], full[0]]], 2, (2, 2), (2, 2), 1),
            "full parent": ([singles + full], 2, (1, 2), (2, 2), 2),
            "room in the leaf": ([[[0]], [[1], run]], 2, (2, 2), (2, 2), 0),
        }
        for name, (parents, depth, before, after, nodes) in cases.items():
            with self.subTest(name):
                image = Image()
                held = image.free + 1
                image.grow_tree(parents, depth)
                free = image.free
                self.mount(image)
                self.assertEqual(self.tool("e2fsck", "-fn").returncode, 0)
                self.assertEqual(self.shape(), before)
                self.write(1022)
                self.writeback()
                self.assertEqual((self.shape(), image.free), (after, free - 1 - nodes))
                # Shorten across leaves and parents, then drop the rest.
                self.truncate(BLOCK)
                self.writeback()
                self.assertEqual((self.shape(), image.free),
                                 ((1, depth if name != "full root" else 2),
                                  held - 1 - (depth if name != "full root" else 2)))
                self.release_everything(held)

    def test_refused_changes_leave_the_disk_alone(self):
        def reserve_all(image):
            image.put("<I", SUPER + 8, image.free)
            image.seal()

        def damage_inode(image):
            image.data[image.inode + 0x7C] ^= 1

        def damage_bitmap(image):
            image.data[image.bitmap * BLOCK + 100] ^= 1

        def miscount(image):
            image.put("<I", SUPER + 0x0C, image.free - 1)
            image.seal()

        def attribute(image):
            image.put("<I", image.inode + 0x68, 5)
            image.seal()

        def alias(image):
            image.grow_tree([[[0], [2]]], 1)
            image.put("<I", image.inode + 0x28 + 28, image.get("<I", image.inode + 0x28 + 16))
            image.seal()

        def unmarked_leaf(image):
            image.grow_tree([[[0]]], 1)
            leaf = image.get("<I", image.inode + 0x28 + 16)
            image.data[image.bitmap * BLOCK + leaf // 8] ^= 1 << (leaf % 8)
            image.put("<I", SUPER + 0x0C, image.free + 1)
            image.put("<H", GROUP + 0x0C, image.get("<H", GROUP + 0x0C) + 1)
            image.seal()

        for change, status in ((reserve_all, -28), (damage_inode, -5), (damage_bitmap, -5),
                               (miscount, -5), (attribute, -95), (alias, -5),
                               (unmarked_leaf, -5)):
            with self.subTest(change.__name__):
                self.mount(Image())
                image = Image()
                change(image)
                self.image = image
                self.disk = (c.c_ubyte * len(image.data)).from_buffer(image.data)
                self.device.value = c.addressof(self.disk)
                self.size.value = max(self.size.value, image.get("<I", image.inode + 4))
                self.write(4)
                before = bytes(image.data)
                self.dirty[1], self.state.value = WRITTEN, 2
                self.assertEqual(self.sync(), status)
                self.assertEqual(bytes(image.data), before)
                self.assertEqual((self.state.value, self.failed.value, self.dirty[1]),
                                 (1 if status == -95 else 2, status == -5, WRITTEN))
                if status == -5:  # An error is final.
                    self.assertEqual(self.sync(), -5)

    def test_interrupted_growth_never_exposes_new_blocks(self):
        for budget in range(6):
            with self.subTest(writes=budget):
                self.mount(Image())
                size = self.size.value
                old = c.string_at(self.base, size)
                self.write(2)
                self.dirty[1], self.state.value = WRITTEN, 2
                self.budget.value = budget
                self.assertEqual((self.sync(), self.failed.value), (-5, 1))
                self.assertEqual(self.read_file(), old)
                self.assertEqual(self.sync(), -5)
                self.assertEqual(self.write_count.value, budget)
                self.write_count.value = 0

    def test_two_rows_cannot_write_the_same_block(self):
        image = Image()
        self.mount(image)
        before = bytes(image.data)
        self.write(2)
        # A second row of the same inode is an alias of every planned block.
        c.memmove(self.row + ROW.size, self.row, ROW.size)
        c.memmove(c.addressof(self.ns) + HEADER.size + 128 * ROW.size + 2 * TIMES.size,
                  c.addressof(self.ns) + HEADER.size + 128 * ROW.size + TIMES.size, TIMES.size)
        struct.pack_into("<I", self.ns, 48, 3)
        self.dirty[1] = self.dirty[2] = WRITTEN
        self.state.value = 2
        self.assertEqual((self.sync(), self.state.value), (-5, 2))
        self.assertEqual(bytes(image.data), before)


if __name__ == "__main__":
    unittest.main(verbosity=2)
