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
        subprocess.run(["nasm", "-f", "elf64", "-I", str(ROOT) + "/",
                        str(ROOT / "kernel/fs/ext4_directory.asm"), "-o", str(obj)], check=True)
        subprocess.run(["ld.lld", "-shared", "-z", "noexecstack", str(obj), "-o", str(lib)],
                       check=True)
        cls.native = ctypes.CDLL(str(lib)).ext4_validate_directory
        cls.native.restype = ctypes.c_int
        cls.native.argtypes = [ctypes.c_char_p, ctypes.c_uint64, ctypes.c_uint32,
                               ctypes.c_uint32, ctypes.c_uint32, ctypes.c_uint64]

    def check(self, data, block, cursor, expected, filetype=True):
        data = bytes(data)
        try:
            rows = ext4_directory_records(data, len(data), block_size=block,
                                          has_filetype=filetype, inode_count=42)
            result = 0 if cursor in {r[0] for r in rows} | {len(data)} else 2
        except ValueError:
            result = 1
        self.assertEqual(result, expected)
        if self.native is not None:
            self.assertEqual(self.native(data, len(data), block, 42, filetype, cursor), expected)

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
                self.check(data * 17, block, 0, 1, flag)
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
