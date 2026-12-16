"""Exercise block boundaries and malformed tails in the native ext4 validator."""

import ctypes
from pathlib import Path
import platform
import shutil
import struct
import subprocess
import tempfile
import unittest

from elf64_model import ext4_directory_records, linux_ext4_root_lookup, LINUX_EIO
from ext4_model import ext4_stream_directory_lookup


ROOT = Path(__file__).resolve().parents[1]


class DirectoryTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.native = None
        if (platform.system() != "Linux" or platform.machine() != "x86_64"
                or not shutil.which("nasm") or not shutil.which("ld.lld")):
            return
        temp = tempfile.TemporaryDirectory()
        cls.addClassCleanup(temp.cleanup)
        obj = Path(temp.name) / "directory.o"
        lib = obj.with_suffix(".so")
        subprocess.run(["nasm", "-DEXT4_TEST=1", "-f", "elf64", "-I", str(ROOT) + "/",
                        str(ROOT / "kernel/fs/ext4_directory.asm"), "-o", str(obj)], check=True)
        subprocess.run(["ld.lld", "-shared", "-z", "noexecstack", str(obj), "-o", str(lib)],
                       check=True)
        cls.library = ctypes.CDLL(str(lib))
        cls.native = cls.library.ext4_validate_directory
        cls.native.restype = ctypes.c_int
        cls.native.argtypes = [ctypes.c_char_p, ctypes.c_uint64, ctypes.c_uint32,
                               ctypes.c_uint32, ctypes.c_uint32, ctypes.c_uint64]
        cls.remaining = cls.library.ext4_test_remaining_in_block
        cls.remaining.restype = ctypes.c_uint32
        cls.remaining.argtypes = [ctypes.c_uint64, ctypes.c_uint64, ctypes.c_uint64]
        cls.decode_name_length = cls.library.ext4_test_decode_name_length
        cls.decode_name_length.restype = ctypes.c_int
        cls.decode_name_length.argtypes = [ctypes.c_void_p, ctypes.c_uint32,
                                           ctypes.c_uint32,
                                           ctypes.POINTER(ctypes.c_uint32)]
        cls.validate_dirent_length = cls.library.ext4_test_validate_dirent_length
        cls.validate_dirent_length.restype = ctypes.c_int
        cls.validate_dirent_length.argtypes = [ctypes.c_void_p, ctypes.c_uint32,
                                               ctypes.c_uint32,
                                               ctypes.POINTER(ctypes.c_uint32)]
        cls.validate_name_bytes = cls.library.ext4_test_validate_name_bytes
        cls.validate_name_bytes.restype = ctypes.c_int
        cls.validate_name_bytes.argtypes = [ctypes.c_void_p, ctypes.c_uint32]
        cls.validate_active_metadata = cls.library.ext4_test_validate_active_metadata
        cls.validate_active_metadata.restype = ctypes.c_int
        cls.validate_active_metadata.argtypes = [ctypes.c_void_p, ctypes.c_uint32]

    def check(self, data, block, cursor, expected, filetype=True, inode_count=42):
        data = bytes(data)
        try:
            rows = ext4_directory_records(data, len(data), block_size=block,
                                          has_filetype=filetype, inode_count=inode_count)
            result = 0 if cursor in {r[0] for r in rows} | {len(data)} else 2
        except ValueError:
            result = 1
        self.assertEqual(result, expected)
        if self.native is not None:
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
        if self.native is None:
            self.skipTest("NASM/LLD x86-64 native fixture is unavailable")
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
        if self.native is None:
            self.skipTest("NASM/LLD x86-64 native fixture is unavailable")
        # 524,288 minimum-size records require one more iteration to see EOF.
        size = 4 * 1024 * 1024
        valid = struct.pack("<IHBB", 0, 8, 0, 0) * (size // 8)
        malformed = valid[:-8] + bytes(8)
        for block in (1024, 2048, 4096):
            for cursor in (0, 4, size - 8, size, size + 1, (1 << 32) + 8):
                expected = 0 if cursor <= size and cursor % 8 == 0 else 2
                self.assertEqual(self.native(valid, size, block, 0, 1, cursor), expected)
                self.assertEqual(self.native(malformed, size, block, 0, 1, cursor), 1)

    def test_assembly_block_remainder_instruction_sequence(self):
        if self.native is None:
            self.skipTest("NASM/LLD x86-64 native fixture is unavailable")
        # Exhaust every reachable offset in three blocks for each supported
        # geometry, then probe the largest permitted directory boundary.
        for block in (1024, 2048, 4096):
            directory_size = block * 3 + 7
            for offset in range(directory_size + 1):
                expected = min(directory_size - offset, block - offset % block)
                self.assertEqual(self.remaining(directory_size, block, offset), expected,
                                 (directory_size, block, offset))
            large_size = 4 * 1024 * 1024
            candidates = {
                0, 1, block - 1, block, block + 1,
                large_size - 1, large_size,
                large_size - block, large_size - block + 1,
            }
            for offset in sorted(candidates):
                expected = min(large_size - offset, block - offset % block)
                self.assertEqual(self.remaining(large_size, block, offset), expected,
                                 (large_size, block, offset))

    def test_assembly_name_length_decoder_matches_specification(self):
        if self.native is None:
            self.skipTest("NASM/LLD x86-64 native fixture is unavailable")
        for has_filetype in (0, 1):
            for inode in (0, 1, 42):
                for rec_len in (8, 12, 16):
                    for low in (0, 1, 255):
                        for high in (0, 1, 0xDE):
                            for remaining in (8, 11, 12, 13):
                                header = bytearray(8)
                                struct.pack_into("<IHBB", header, 0,
                                                 inode, rec_len, low, high)
                                checksum_tail = (
                                    inode == 0 and rec_len == 12 and
                                    low == 0 and high == 0xDE and remaining == 12
                                )
                                if has_filetype:
                                    model_length = low
                                elif checksum_tail:
                                    model_length = 0
                                else:
                                    model_length = low + 256 * high
                                valid = model_length <= 255
                                raw = ctypes.create_string_buffer(bytes(header), 8)
                                out_length = ctypes.c_uint32(0xFFFFFFFF)
                                status = self.decode_name_length(
                                    raw, has_filetype, remaining,
                                    ctypes.byref(out_length))
                                self.assertEqual(status, 0 if valid else 1,
                                                 (has_filetype, inode, rec_len,
                                                  low, high, remaining))
                                if valid:
                                    self.assertEqual(out_length.value, model_length)

    def test_assembly_record_length_geometry_matches_specification(self):
        if self.native is None:
            self.skipTest("NASM/LLD x86-64 native fixture is unavailable")
        rec_lengths = list(range(512)) + [65532, 65535]
        name_lengths = (0, 1, 7, 8, 247, 248, 255)
        remaining_values = (0, 7, 8, 11, 12, 15, 16, 31, 32,
                            255, 256, 511, 65535)
        for rec_len in rec_lengths:
            header = bytearray(8)
            struct.pack_into("<H", header, 4, rec_len)
            raw = ctypes.create_string_buffer(bytes(header), 8)
            for name_len in name_lengths:
                for remaining in remaining_values:
                    expected = (
                        rec_len >= 8 and rec_len % 4 == 0 and
                        rec_len <= remaining and name_len + 8 <= rec_len
                    )
                    out_rec_len = ctypes.c_uint32(0xFFFFFFFF)
                    status = self.validate_dirent_length(
                        raw, name_len, remaining, ctypes.byref(out_rec_len))
                    self.assertEqual(status, 0 if expected else 1,
                                     (rec_len, name_len, remaining))
                    if expected:
                        self.assertEqual(out_rec_len.value, rec_len)

    def test_assembly_name_byte_scan_matches_specification(self):
        if self.native is None:
            self.skipTest("NASM/LLD x86-64 native fixture is unavailable")

        def validate(sample):
            raw = ctypes.create_string_buffer(bytes(sample), max(1, len(sample)))
            return self.validate_name_bytes(raw, len(sample))

        self.assertEqual(validate(b""), 1)
        for value in range(256):
            expected = 0 if value not in (0, ord('/')) else 1
            self.assertEqual(validate(bytes([value])), expected, value)

        for length in range(1, 65):
            valid = bytearray([ord('a')] * length)
            self.assertEqual(validate(valid), 0, ("valid", length))
            for bad_byte in (0, ord('/')):
                for index in range(length):
                    sample = valid.copy()
                    sample[index] = bad_byte
                    self.assertEqual(validate(sample), 1,
                                     (length, index, bad_byte))

    def test_assembly_active_inode_and_filetype_guards_match_specification(self):
        if self.native is None:
            self.skipTest("NASM/LLD x86-64 native fixture is unavailable")
        inode_values = (0, 1, 2, 7, 255, 256, 65535, 0xFFFFFFFE, 0xFFFFFFFF)
        inode_counts = (0, 1, 7, 255, 256, 65535, 0xFFFFFFFF)
        header = ctypes.create_string_buffer(8)
        for inode in inode_values:
            struct.pack_into("<I", header, 0, inode)
            for inode_count in inode_counts:
                for file_type in range(256):
                    struct.pack_into("B", header, 7, file_type)
                    expected = inode <= inode_count and file_type <= 7
                    status = self.validate_active_metadata(header, inode_count)
                    self.assertEqual(status, 0 if expected else 1,
                                     (inode, inode_count, file_type))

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
                trace = []

                def read(logical):
                    trace.append(logical)
                    value = blocks[logical]
                    if isinstance(value, Exception):
                        raise value
                    return value

                if self.native is not None:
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
                    trace.clear()
                    self.assertEqual(ext4_stream_directory_lookup(
                        raw, name, block_size=size, inode_count=0xFFFFFFFF,
                        has_filetype=filetype, read_block=read), expected)
                    self.assertEqual(trace, list(range(count)))
                    if self.native is not None:
                        native_trace.clear()
                        self.assertEqual(native(bytes(raw), name, len(name), context), expected)
                        self.assertEqual(native_trace, trace)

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
                self.check(data * (4194304 // block), block, 4194304, 0, flag)
                self.check(data * (4194304 // block + 1), block, 0, 1, flag)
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
            self.assertEqual(linux_ext4_root_lookup(bytes(corrupt), len(corrupt),
                                                   b"x", block_size=1024, inode_count=42),
                             -LINUX_EIO)
        self.check(data, 1024, 0, 1, filetype=False)


if __name__ == "__main__":
    unittest.main()
