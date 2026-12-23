"""Exercise block boundaries and malformed tails in the native ext4 validator.

The native validator is the Rust kernel module (kernel/rust/src/fs/
ext4_directory.rs, M665), loaded through tools/rust_harness.py.
"""

import ctypes
import struct
import unittest

import rust_harness


# The largest directory that the kernel checks.
MOST_BYTES = 64 * 1024 * 1024


class DirectoryTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.library = rust_harness.load()
        cls.native = cls.library.ext4_validate_directory
        cls.native.restype = ctypes.c_int
        cls.native.argtypes = [ctypes.c_char_p, ctypes.c_uint64, ctypes.c_uint32,
                               ctypes.c_uint32, ctypes.c_uint32, ctypes.c_uint64]

    def check(self, data, block, cursor, expected, filetype=True, inode_count=42):
        data = bytes(data)
        self.assertEqual(self.native(data, len(data), block, inode_count,
                                     filetype, cursor), expected)

    def test_active_record_unsigned_bounds_and_deleted_bypass(self):
        # Exercise .name in the production loop, including signed/unsigned
        # disagreement, and the raw high byte following the legacy decoder.
        bounds = ((0, 0), (1, 0), (1, 1), (0x7fffffff, 0x80000000),
                  (0x80000000, 0x7fffffff), (0x80000000, 0x80000000),
                  (0xffffffff, 0xfffffffe), (0xffffffff, 0xffffffff))
        for inode, limit in bounds:
            for high in range(256):
                with self.subTest(inode=inode, limit=limit, high=high):
                    data = struct.pack("<IHBB4s", inode, 12, 1, high, b"x")
                    typed_ok = not inode or (inode <= limit and high <= 7)
                    legacy_ok = high == 0 and inode <= limit
                    self.check(data, 1024, 0, 0 if typed_ok else 1, True, limit)
                    self.check(data, 1024, 0, 0 if legacy_ok else 1, False, limit)

        for length, name in ((0, b""), (1, b"\0"), (1, b"/")):
            for inode in (0, 1):
                data = struct.pack("<IHBB4s", inode, 12, length, 0, name)
                for typed in (False, True):
                    self.check(data, 1024, 0, 1 if inode else 0, typed)
        # An active record cannot claim the deleted checksum-tail exception.
        for inode in (0, 1):
            data = struct.pack("<IHBB4x", inode, 12, 0, 0xde)
            self.check(data, 1024, 0, 1 if inode else 0, False)

    def test_validator_entry_guards_and_full_width_cookies(self):
        self.assertEqual(self.native(None, 0, 1024, 0, 0, 0), 1)
        # Zero size isolates the input guards from the record checks.
        for block in range(4098):
            result = 0 if block in (1024, 2048, 4096) else 1
            self.assertEqual(self.native(b"", 0, block, 0, 1, 0), result, block)
        for flag in (2, 0x80000000, 0xffffffff):
            self.assertEqual(self.native(b"", 0, 4096, 0, flag, 0), 1)
        for cursor in (0, 1, 1 << 32, (1 << 64) - 1):
            self.check(b"", 1024, cursor, 0 if cursor == 0 else 2)
        for length in range(1, 8):
            for cursor in (0, 8, 8 + length):
                self.check(struct.pack("<IHBB", 0, 8, 0, 0) + bytes(length),
                           1024, cursor, 1)

    def test_maximum_record_count_and_last_record_rejection(self):
        # 524,288 minimum-size records require one more iteration to see EOF.
        size = 4 * 1024 * 1024
        valid = struct.pack("<IHBB", 0, 8, 0, 0) * (size // 8)
        malformed = valid[:-8] + bytes(8)
        for block in (1024, 2048, 4096):
            for cursor in (0, 4, size - 8, size, size + 1, (1 << 32) + 8):
                expected = 0 if cursor <= size and cursor % 8 == 0 else 2
                self.assertEqual(self.native(valid, size, block, 0, 1, cursor), expected)
                self.assertEqual(self.native(malformed, size, block, 0, 1, cursor), 1)

    def test_streaming_lookup_beyond_old_cache_limit(self):
        read_type = ctypes.CFUNCTYPE(ctypes.c_int, ctypes.c_void_p,
                                     ctypes.c_uint32, ctypes.c_void_p)
        for size in (1024, 2048, 4096):
            for filetype in (0, 1):
                raw = bytearray(128)
                struct.pack_into("<H", raw, 0, 0x41ED)
                struct.pack_into("<I", raw, 4, size * 20)
                blocks = []
                for n in range(20):
                    block = bytearray(size)
                    name = b"target" if n == 18 else b"other"
                    struct.pack_into("<IHBB", block, 0, 0xFFFFFFFF if n == 18 else 2,
                                     size, len(name), filetype)
                    block[8:8 + len(name)] = name
                    blocks.append(bytes(block))
                native = self.library.ext4_directory_stream_lookup
                native.argtypes = [ctypes.c_void_p, ctypes.c_char_p,
                                   ctypes.c_uint32, ctypes.c_void_p]
                native.restype = ctypes.c_int64
                buffer = ctypes.create_string_buffer(8192)
                scratch = (ctypes.addressof(buffer) + 4095) & ~4095
                native_trace = []

                @read_type
                def transfer(inode, logical, dest):
                    native_trace.append(logical)
                    value = blocks[logical]
                    if value is None:
                        return 1
                    if isinstance(value, Exception):
                        return -1
                    if dest != scratch:
                        return -1
                    ctypes.memmove(dest, value, size)
                    return 0

                context = ctypes.create_string_buffer(struct.pack(
                    "<IIIIQQ", size, 0xFFFFFFFF, filetype, 0,
                    ctypes.cast(transfer, ctypes.c_void_p).value, scratch), 32)

                def check(name, expected, count):
                    native_trace.clear()
                    self.assertEqual(native(bytes(raw), name, len(name), context), expected)
                    self.assertEqual(native_trace, list(range(count)))

                check(b"target", 0xFFFFFFFF, 20)
                check(b"other", 2, 20)
                check(b"missing", 0, 20)
                last = blocks[-1]
                blocks[-1] = bytes(size)
                check(b"target", -3, 20)
                blocks[-1] = None
                check(b"target", -1, 20)
                blocks[-1] = OSError("read failure")
                check(b"target", -2, 20)
                blocks[-1] = last
                struct.pack_into("<I", raw, 4, size * 20 - 1)
                check(b"target", -1, 0)

    def test_geometry_cookies_and_checksum_tail(self):
        for block in (1024, 2048, 4096):
            data = bytearray(block)
            struct.pack_into("<IHBB1s", data, 0, 42, block - 12, 1, 0, b"x")
            struct.pack_into("<IHBB", data, block - 12, 0, 12, 0, 0xDE)
            for flag in (False, True):
                for cookie in (0, block - 12, block, block * 16):
                    self.check(data * 16, block, cookie, 0, flag)
                for cookie in (1, block + 12, block * 16 + 1, 1 << 32):
                    self.check(data * 16, block, cookie, 2, flag)
                self.check(data * 17, block, 0, 0, flag)
                self.check(data * 17, block, block * 16 + block - 12, 0, flag)
                self.check(data * 17, block, block * 17, 0, flag)
                self.check(data * 17, block, block * 16 + 1, 2, flag)
                # A malformed late block overrides even a valid early cookie.
                broken = bytearray(data * 17)
                broken[block * 16 + 4:block * 16 + 6] = b"\0\0"
                self.check(broken, block, 0, 1, flag)
                # Arena-sized directories are permitted; an oversized buffer
                # is rejected before any record is inspected.
                self.check(data * (MOST_BYTES // block), block, MOST_BYTES, 0, flag)
                self.check(data * (MOST_BYTES // block + 1), block, 0, 1, flag)
            self.check(data, 512, 0, 1)
            self.check(data, 1536, 0, 1)
            self.check(data, 8192, 0, 1)

    def test_malformed_later_block_invalidates_early_hit_and_cookie(self):
        data = bytearray(2048)
        for start in (0, 1024):
            struct.pack_into("<IHBB1s", data, start, 1, 1024, 1, 1, b"x")
        self.check(data, 1024, 0, 0)
        for offset, value in ((1024, 43), (1029, 0), (1030, 0), (1031, 8),
                              (1032, 0), (1032, ord("/")), (5, 8)):
            corrupt = data.copy()
            corrupt[offset] = value
            self.check(corrupt, 1024, 0, 1)
        self.check(data, 1024, 0, 1, filetype=False)


if __name__ == "__main__":
    unittest.main()
