"""Run the same ext4 block lookups against the model and the Rust kernel code."""

from __future__ import annotations

import ctypes
from pathlib import Path
import random
import struct
import unittest

import rust_harness
from elf64_model import LINUX_EIO, ext4_map_extent_block, linux_ext4_first_extent_block
from ext4_model import Ext4InodeReader, Ext4ReadCache


ROOT = Path(__file__).resolve().parents[1]
MAX_BLOCKS = 1 << 48
READ = ctypes.CFUNCTYPE(ctypes.c_int, ctypes.c_void_p, ctypes.c_uint64)


def node(depth, *entries, size=60, magic=0xF30A, maximum=None, count=None):
    """Pack index (key, child) or leaf (key, length, first block) entries."""
    data = bytearray(size)
    if maximum is None:
        maximum = (size - 12) // 12
    if count is None:
        count = len(entries)
    struct.pack_into("<HHHHI", data, 0, magic, count, maximum, depth, 0)
    for i, entry in enumerate(entries, 1):
        address = entry[-1]
        lo, hi = address & 0xFFFFFFFF, address >> 32
        if depth:
            struct.pack_into("<IIHH", data, i * 12, entry[0], lo, hi, 0)
        else:
            struct.pack_into("<IHHI", data, i * 12, entry[0], entry[1], hi, lo)
    return bytes(data)


class ExtentLookupTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.native = None
        # M666: the lookups are Rust; the host harness builds the kernel source.
        cls.library = rust_harness.load()
        if cls.library is None:
            return
        cls.native = cls.library.ext4_map_extent_block
        cls.native.restype = ctypes.c_int64
        cls.native.argtypes = [ctypes.c_void_p, ctypes.c_uint64, ctypes.c_uint64,
                               ctypes.c_uint32, READ]

    def lookup(self, root, logical, blocks, expected, reads, *, size=4096, count=MAX_BLOCKS):
        trace = []

        def read(number):
            trace.append(number)
            return blocks[number]

        try:
            result = ext4_map_extent_block(root, logical, filesystem_block_count=count,
                                           block_size=size, read_block=read)
        except ValueError:
            result = -1
        self.assertEqual((result, trace), (expected, reads))
        if self.native is None:
            return

        trace.clear()

        @READ
        def transfer(buffer, number):
            trace.append(number)
            data = blocks.get(number)
            if buffer % 4096 or data is None or len(data) != size or size > 4096:
                return 1
            ctypes.memmove(buffer, data, size)
            return 0

        inode = bytearray(128)
        struct.pack_into("<I", inode, 32, 0x80000)
        inode[40:100] = root
        physical = self.native(bytes(inode), logical, count, size, transfer)
        self.assertEqual((physical, trace), (expected or 0, reads))

    def test_read_cache_hits_collisions_failure_and_invalidation(self):
        high = (1 << 32) + 1
        for size in (1024, 2048, 4096):
            data = {1: b"A" * size, 2: b"B" * size, high: b"C" * size}
            trace = []

            def read(block):
                trace.append(block)
                return data[block]

            model = Ext4ReadCache(size, read)
            if self.native is not None:
                native = self.library.ext4_read_cached_block
                native.argtypes = [ctypes.c_void_p, ctypes.c_uint64,
                                   ctypes.c_void_p, ctypes.c_void_p,
                                   ctypes.c_uint32, READ]
                native.restype = ctypes.c_int
                tags = (ctypes.c_uint64 * 4)()
                slots = ctypes.create_string_buffer(4 * 4096)
                scratch = ctypes.create_string_buffer(8192)
                dest = (ctypes.addressof(scratch) + 4095) & ~4095
                native_trace = []

                @READ
                def transfer(pointer, block):
                    native_trace.append(block)
                    if pointer != dest:
                        return 1
                    value = data.get(block)
                    if value is None:
                        # Simulate a failed transfer that overwrote scratch.
                        ctypes.memset(pointer, 0xCC, size)
                        return 1
                    ctypes.memmove(pointer, value, size)
                    return 0

            def check(block, expected, reads):
                trace.clear()
                value = None if expected is None else expected * size
                self.assertEqual(model.read(block), value)
                self.assertEqual(trace, reads)
                if self.native is not None:
                    native_trace.clear()
                    ctypes.memset(dest, 0xA5, 4096)
                    status = native(dest, block, tags, slots, size, transfer)
                    self.assertEqual(status, int(value is None))
                    self.assertEqual(list(tags), model.tags)
                    self.assertEqual(native_trace, reads)
                    if value is not None:
                        self.assertEqual(ctypes.string_at(dest, size), value)
                        self.assertEqual(ctypes.string_at(dest + size, 4096 - size),
                                         b"\xA5" * (4096 - size))

            check(1, b"A", [1])
            check(2, b"B", [2])
            check(1, b"A", [])
            check(high, b"C", [high])
            check(2, b"B", [])
            check(1, b"A", [1])
            check(5, None, [5])
            check(1, b"A", [1])
            check(0, None, [])
            # Simulate write invalidation, then a changed disk block.
            data[1] = b"D" * size
            model.invalidate()
            if self.native is not None:
                ctypes.memset(tags, 0, ctypes.sizeof(tags))
            check(1, b"D", [1])

    def test_inode_reader_crosses_descriptor_pages_and_retries_failed_reads(self):
        size, ipg, record_size = 1024, 16, 128
        first, second = bytearray(size), bytearray(size)
        high = (1 << 32) + 80
        struct.pack_into("<I", first, 15 * 64 + 8, 30)
        struct.pack_into("<I", second, 8, high & 0xFFFFFFFF)
        struct.pack_into("<I", second, 40, high >> 32)
        data = {2: bytes(first), 3: bytes(second), 30: b"A" * size,
                31: b"B" * size, high: b"C" * size, high + 1: b"D" * size}
        trace = []

        def read(block):
            trace.append(block)
            return data[block]

        model = Ext4InodeReader(blocks=high + 2, gdt_start=2, inode_count=272,
                                inodes_per_group=ipg, block_size=size,
                                inode_size=record_size, desc_size=64, read_block=read)
        operations = (
            (241, b"A", [2, 30], 2, 30, 0),
            (256, b"B", [31], 2, 31, 896),
            (257, b"C", [3, high], 3, high, 0),
            (272, b"D", [high + 1], 3, high + 1, 896),
            (273, None, [], 3, 0, 0),
            (1, None, [2], 2, 0, 0),
            (257, b"C", [3, high], 3, high, 0),
        )
        if self.native is not None:
            native = self.library.ext4_read_inode_record
            native.argtypes = [ctypes.c_uint32, ctypes.c_void_p, READ,
                               ctypes.c_void_p, ctypes.c_void_p]
            native.restype = ctypes.c_void_p
            context = ctypes.create_string_buffer(struct.pack(
                "<QQQQIIIIII", high + 2, 2, 0, 0, 272, ipg, size,
                record_size, 64, 0), 56)
            scratch = [ctypes.create_string_buffer(8192) for _ in range(2)]
            pages = [(ctypes.addressof(buf) + 4095) & ~4095 for buf in scratch]
            native_trace = []

            @READ
            def transfer(buffer, block):
                native_trace.append(block)
                payload = data.get(block)
                if payload is None:
                    return 1
                ctypes.memmove(buffer, payload, size)
                return 0

        def check(inode, value, reads, tag, disk, offset):
            trace.clear()
            expected = None if value is None else value * record_size
            self.assertEqual(model.read(inode), expected)
            self.assertEqual((trace, model.cached_gdt, model.disk_block,
                              model.inode_offset), (reads, tag, disk, offset))
            if self.native is not None:
                native_trace.clear()
                pointer = native(inode, context, transfer, *pages)
                self.assertEqual(ctypes.string_at(pointer, record_size)
                                 if pointer else None, expected)
                fields = struct.unpack("<QQQQIIIIII", context.raw)
                self.assertEqual((native_trace, fields[2], fields[3], fields[-1]),
                                 (reads, tag, disk, offset))

        for args in operations:
            with self.subTest(inode=args[0]):
                check(*args)
        saved = data.pop(2)
        check(241, None, [2], 0, 0, 0)
        data[2] = saved
        check(241, b"A", [2, 30], 2, 30, 0)
        saved = data.pop(31)
        check(256, None, [31], 2, 0, 0)
        data[31] = saved
        check(256, b"B", [31], 2, 31, 896)

    def test_native_rejects_missing_inode_flag_and_callback(self):
        if self.native is None:
            self.skipTest("native comparisons require x86-64 Linux and a Rust toolchain")
        inode = bytearray(128)
        inode[40:100] = node(0, (0, 1, 3))
        self.assertEqual(self.native(None, 0, 40, 4096, READ()), -1)
        self.assertEqual(self.native(bytes(inode), 0, 40, 4096, READ()), -1)
        struct.pack_into("<I", inode, 32, 0x80000)
        self.assertEqual(self.native(bytes(inode), 0, 40, 4096, READ()), 3)
        inode[40:100] = node(1, (0, 4))
        self.assertEqual(self.native(bytes(inode), 0, 40, 4096, READ()), -1)

    def test_selects_only_one_branch_per_level_and_handles_sparse_holes(self):
        high = (1 << 32) + 18
        root = node(2, (3, 20), (30, high))
        blocks = {
            20: node(1, (3, 50), (9, 51), size=4096),
            high: node(1, (30, 52), size=4096),
            50: node(0, (3, 2, 100), (6, 3, 150), size=4096),
            51: node(0, (9, 2, 500), size=4096),
            52: node(0, (30, 3, high + 1), size=4096),
        }
        for logical, physical, reads in (
            (0, None, []), (3, 100, [20, 50]), (4, 101, [20, 50]),
            (5, None, [20, 50]), (8, 152, [20, 50]), (9, 500, [20, 51]),
            (29, None, [20, 51]), (30, high + 1, [high, 52]),
            (32, high + 3, [high, 52]), (33, None, [high, 52]),
        ):
            with self.subTest(logical=logical):
                self.lookup(root, logical, blocks, physical, reads)

    def test_max_depth_and_exact_logical_and_physical_ends(self):
        key = 0xFFFF8000
        root = node(5, (key, 1))
        blocks = {i: node(5 - i, (key, i + 1), size=1024) for i in range(1, 5)}
        blocks[5] = node(0, (key, 0x8000, MAX_BLOCKS - 0x8000), size=1024)
        self.lookup(root, 0xFFFFFFFF, blocks, MAX_BLOCKS - 1, [1, 2, 3, 4, 5], size=1024)
        self.lookup(node(6, (0, 1)), 0, {}, -1, [])

    def test_inline_holes_and_first_block_wrapper(self):
        self.lookup(node(0), 0, {}, None, [])
        self.lookup(node(0, (2, 1, 9)), 0, {}, None, [])
        self.lookup(node(0, (2, 1, 9)), 2, {}, 9, [], count=10)
        self.lookup(node(0, (0, 1, 9), (1, 1, 10)), 0, {}, -1, [], count=10)
        self.lookup(node(0, (0, 1, 9)), 1 << 32, {}, -1, [])
        for size in (0, 512, 3072, 8192):
            self.lookup(node(0), 0, {}, -1, [], size=size)
        root = node(1, (0, 7))
        leaf = node(0, (0, 1, 90), size=4096)
        self.assertEqual(linux_ext4_first_extent_block(root, block_count=91, read_block={7: leaf}.__getitem__), 90)
        for data in (node(0), node(0, (1, 1, 4)), node(0, (0, 1, 4), (1, 0, 5)), root):
            self.assertEqual(linux_ext4_first_extent_block(data), -LINUX_EIO)

    def test_entire_index_is_checked_before_io(self):
        for root in (
            node(1), node(1, (0, 0)), node(1, (0, 5), maximum=5),
            node(1, (0, 5), magic=0), node(1, (0, 5), count=5),
            node(1, (0, 5), (0, 6)), node(1, (2, 5), (1, 6)),
            node(1, (0, 5), (1, 0)), node(1, (0, 5), (1, 100)),
            node(1, (0, 5), (1, 1 << 32)),
        ):
            with self.subTest(root=root):
                self.lookup(root, 0, {}, -1, [], count=100)

    def test_child_must_fit_the_parent_interval(self):
        root = node(2, (4, 7), (12, 8))
        for bad in (
            node(0, (4, 1, 9), size=4096), node(1, size=4096),
            node(1, (4, 7), size=4096), node(1, (4, 10), (5, 7), size=4096),
            node(1, (3, 10), size=4096), node(1, (5, 10), size=4096),
            node(1, (4, 10), (12, 11), size=4096),
        ):
            with self.subTest(header=bad[:36]):
                self.lookup(root, 4, {7: bad}, -1, [7])
        for leaf in (
            node(0, (3, 1, 20), size=4096), node(0, (5, 1, 20), size=4096),
            node(0, (4, 9, 20), size=4096), node(0, (4, 1, 20), (11, 2, 30), size=4096),
            node(0, (4, 1, 7), size=4096), node(0, (4, 3, 9), size=4096),
        ):
            self.lookup(root, 4, {7: node(1, (4, 10), size=4096), 10: leaf}, -1, [7, 10])

    def test_unique_child_addresses_use_all_48_bits(self):
        high = (1 << 32) + 6
        root = node(1, (0, 6), (10, 70), (20, high))
        self.lookup(root, 20, {high: node(0, (20, 1, 30), size=4096)}, 30, [high])
        self.lookup(node(1, (0, high), (10, 70), (20, high)), 0, {}, -1, [])
        self.lookup(node(1, (0, 6), (10, 70), (20, 70)), 0, {}, -1, [])

    def test_unreadable_corrupt_and_overfull_leaves(self):
        root = node(1, (0, 4))
        self.lookup(root, 0, {}, -1, [4])
        for size in (1024, 2048, 4096):
            capacity = (size - 12) // 12
            good = (0, 2, 12)
            for leaf in (
                bytes(size - 1), node(0, size=size), node(0, good, size=size, magic=0),
                node(0, good, size=size, maximum=0), node(0, good, size=size, maximum=capacity + 1),
                node(0, good, size=size, count=2, maximum=1), node(1, (0, 7), size=size),
                node(0, good, (1, 1, 40), size=size), node(0, good, (2, 0, 40), size=size),
                node(0, good, (2, 0x8001, 40), size=size), node(0, good, (2, 2, 99), size=size),
                node(0, good, (2, 1, 0), size=size),
            ):
                with self.subTest(size=size, header=leaf[:36]):
                    self.lookup(root, 0, {4: leaf}, -1, [4], size=size, count=100)
            entries = [(i * 2, 1, 100 + i) for i in range(capacity)]
            self.lookup(root, entries[-1][0], {4: node(0, *entries, size=size)},
                        entries[-1][2], [4], size=size)

    def test_generated_lookups_match_flat_block_map(self):
        rng = random.Random(393)
        for _ in range(10):
            blocks, index, flat = {}, [], {}
            key = rng.randrange(4)
            for child in range(4):
                index.append((key, 20 + child))
                entries = []
                for i in range(8):
                    length = rng.randint(1, 8)
                    base = 1000 * (child + 1) + 10 * i
                    entries.append((key, length, base))
                    flat.update((key + j, base + j) for j in range(length))
                    key += length + rng.randrange(5)
                blocks[20 + child] = node(0, *entries, size=2048)
            root = node(1, *index)
            for logical in range(key + 2):
                selected = [child for start, child in index if start <= logical]
                self.lookup(root, logical, blocks, flat.get(logical), selected[-1:], size=2048)


class Ext4InodeMapAdapterTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.library = rust_harness.load()
        if cls.library is None:
            raise unittest.SkipTest("requires the x86-64 Linux Rust host harness")
        cls.map_block = cls.library.ext4_inode_map_block
        cls.map_block.argtypes = [ctypes.c_void_p, ctypes.c_uint64]
        cls.map_block.restype = ctypes.c_int64
        cls.first_block_legacy = cls.library.rust_test_ext4_inode_first_block
        cls.first_block_legacy.argtypes = [ctypes.c_void_p]
        cls.first_block_legacy.restype = ctypes.c_uint64
        cls.block_count = ctypes.c_uint64.in_dll(cls.library, "ext4_block_count")
        cls.block_size = ctypes.c_uint32.in_dll(cls.library, "ext4_block_size")
        cls.child = (ctypes.c_uint8 * 4096).in_dll(
            cls.library, "ext4_test_cached_extent"
        )

    def setUp(self):
        self.block_count.value = MAX_BLOCKS
        self.block_size.value = 4096
        ctypes.memset(self.child, 0, ctypes.sizeof(self.child))

    @staticmethod
    def inode_for(root: bytes):
        inode = bytearray(128)
        struct.pack_into("<I", inode, 32, 0x80000)
        inode[40:100] = root
        return ctypes.create_string_buffer(bytes(inode), len(inode))

    def lookup(self, root: bytes, logical: int) -> int:
        inode = self.inode_for(root)
        return self.map_block(ctypes.addressof(inode), logical)

    def first_block(self, root: bytes) -> int:
        inode = self.inode_for(root)
        return self.first_block_legacy(ctypes.addressof(inode))

    def test_leaf_mapping_hole_and_filesystem_geometry(self):
        root = node(0, (3, 2, 100))
        self.assertEqual(self.lookup(root, 3), 100)
        self.assertEqual(self.lookup(root, 4), 101)
        self.assertEqual(self.lookup(root, 5), 0)

        self.block_count.value = 101
        self.assertEqual(self.lookup(root, 3), -1)
        self.block_count.value = MAX_BLOCKS
        self.block_size.value = 512
        self.assertEqual(self.lookup(root, 3), -1)

    def test_legacy_rax_entry_maps_logical_zero_and_fails_closed(self):
        mapped = node(0, (0, 2, 100))
        self.assertEqual(
            self.first_block(mapped),
            linux_ext4_first_extent_block(mapped, block_count=MAX_BLOCKS, block_size=4096),
        )

        hole = node(0, (1, 2, 101))
        self.assertLess(
            linux_ext4_first_extent_block(hole, block_count=MAX_BLOCKS, block_size=4096),
            0,
        )
        self.assertEqual(self.first_block(hole), 0)
        self.assertEqual(self.first_block(node(0)), 0)
        self.assertEqual(self.first_block_legacy(None), 0)

        self.block_count.value = 100
        self.assertEqual(self.first_block(mapped), 0)

    def test_legacy_rax_entry_uses_the_cached_index_callback(self):
        child = node(0, (0, 2, 111), size=4096)
        ctypes.memmove(self.child, child, len(child))
        root = node(1, (0, 20))
        expected = linux_ext4_first_extent_block(
            root,
            block_count=MAX_BLOCKS,
            block_size=4096,
            read_block={20: child}.__getitem__,
        )
        self.assertEqual(self.first_block(root), expected)

    def test_index_read_uses_the_cached_callback(self):
        child = node(0, (3, 2, 100), size=4096)
        ctypes.memmove(self.child, child, len(child))
        root = node(1, (3, 20))
        self.assertEqual(self.lookup(root, 3), 100)

if __name__ == "__main__":
    unittest.main(verbosity=2)
