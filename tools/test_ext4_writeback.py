#!/usr/bin/env python3
"""Save changed files to real filesystem images with the kernel's code.

The tests make system calls and do the same to a directory of the host. What
debugfs then finds in the image must be the same, and e2fsck must be content
with it, also after a power cut at any moment.
"""
import ctypes as c
import errno
import gzip
import mmap
import os
from pathlib import Path
import random
import shutil
import stat
import struct
import subprocess
import tempfile
import unittest

import kernel_library

FIXTURE = Path(__file__).resolve().parent / "fixtures" / "nvme-ext4.img.gz"
BLOCK = 4096
SUPER, GROUP = 1024, BLOCK
INODE, INODE_BYTES = 12, 256  # /hello.txt
CALLS = {"read": 0, "write": 1, "open": 2, "close": 3, "lseek": 8, "pread": 17, "pwrite": 18, "msync": 26, "fsync": 74,
         "fdatasync": 75, "truncate": 76, "ftruncate": 77, "rename": 82, "mkdir": 83, "rmdir": 84,
         "link": 86, "unlink": 87, "symlink": 88, "chmod": 90, "lchown": 94, "sync": 162,
         "utimensat": 280, "fallocate": 285}
ENOSPC, EIO, EOPNOTSUPP = 28, 5, 95
# What describes the disk to the kernel, before the files whose metadata is in
# memory at once: 64 bytes for each one, and 48 for its times.
HEADER = struct.Struct("<QIIIIIIQQII")
NODES = 512
CONTEXT_SIZE = HEADER.size + NODES * (64 + 48)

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
        self.table = self.get("<I", GROUP + 8)
        self.inode = self.table * BLOCK + (INODE - 1) * INODE_BYTES

    def get(self, form, offset):
        return struct.unpack_from(form, self.data, offset)[0]

    def put(self, form, offset, *values):
        struct.pack_into(form, self.data, offset, *values)


LOGGED = 16384


class Logged(c.Structure):
    _fields_ = [("block", c.c_uint64), ("kind", c.c_uint64), ("data", c.c_ubyte * BLOCK)]


class Refused(OSError):
    pass


class System:
    """The kernel's file system calls on an image, from one start to the next."""

    RECORDS = {
        "ext4_namespace": c.c_ubyte * CONTEXT_SIZE, "ext4_snapshot_free_blocks": c.c_ubyte * (1 << 18),
        "EXT4_CHANGED_PAGES": c.c_ubyte * (1 << 16), "EXT4_SHARED_MAPPING_PINS": c.c_ubyte * NODES,
        "ext4_snapshot_capacities": c.c_uint32 * NODES, "ext4_snapshot_dirty_rows": c.c_ubyte * NODES,
        "kernel_user_snapshot_dirty": c.c_ubyte, "ext4_writeback_failed": c.c_ubyte,
        "EXT4_FREE_ROWS": c.c_uint32, "EXT4_RECLAIM_PAUSE": c.c_uint32,
        "EXT4_MEMORY_DIRECTORY": c.c_uint32, "EXT4_ONLY_IN_MEMORY": c.c_uint64 * 64,
        "EXT4_LAST_INODE": c.c_uint32, "kernel_tsc_hz": c.c_uint64, "kernel_boot_epoch_seconds": c.c_uint64,
        "kernel_tsc_base": c.c_uint64, "ext4_block_size": c.c_uint32, "ext4_block_count": c.c_uint64,
        "ext4_inode_count": c.c_uint32, "ext4_dirent_has_filetype": c.c_uint32,
        "ext4_checksum_type": c.c_ubyte, "ext4_checksum_seed": c.c_uint32,
        "ext4_inode_reader": c.c_ubyte * 56, "ext4_root_mode": c.c_uint32,
        "ext4_host_disk": c.c_uint64, "ext4_host_disk_blocks": c.c_uint64,
        "ext4_host_disk_budget": c.c_uint64, "ext4_host_disk_write_count": c.c_uint64,
        "ext4_host_disk_logged": c.c_uint64,
        "kernel_elf64_test_plan": c.c_ubyte * 848, "kernel_user_cwd_node": c.c_uint64,
        "kernel_user_ids": c.c_uint32 * 6, "kernel_user_fsids": c.c_uint32 * 2,
        "kernel_user_group_count": c.c_uint32, "kernel_user_descriptors": c.c_uint32 * 4096,
        "kernel_user_ext4_files": c.c_ubyte * (8 * 32), "kernel_elf64_process_state": c.c_uint64 * 13,
        "ext4_host_switch_count": c.c_uint32,
    }
    USER_BYTES = 1 << 20

    def __init__(self, test, lib, disk, memory=1 << 24):
        self.lib, self.disk = lib, disk
        self.records = {}
        for name, kind in self.RECORDS.items():
            data = kind.in_dll(lib, name)
            start, length = c.addressof(data), c.sizeof(data)
            test.addCleanup(c.memmove, start, c.string_at(start, length), length)
            c.memset(start, 0, length)
            self.records[name] = data
        test.addCleanup(lib.ext4_host_prepare_writer, False)
        lib.ext4_host_prepare_writer(True)
        self.user = mmap.mmap(-1, self.USER_BYTES)
        self.arena = mmap.mmap(-1, memory)
        self.user_at, self.arena_at = (c.addressof(c.c_ubyte.from_buffer(area))
                                       for area in (self.user, self.arena))
        # A process whose memory is this one segment, and its page tables.
        plan = self.records["kernel_elf64_test_plan"]
        struct.pack_into("<II", plan, 16, 1, 1)
        struct.pack_into("<QQQQIIQ", plan, 80, 0, self.user_at, self.USER_BYTES, self.USER_BYTES, 6, 0, 1)
        process = self.records["kernel_elf64_process_state"]
        process[1], process[11] = 0x3000, 0x1000
        self.set("kernel_tsc_hz", 1 << 32)
        self.set("kernel_boot_epoch_seconds", 1_700_000_000)
        self.set("ext4_host_disk", c.addressof(c.c_ubyte.from_buffer(disk)))
        self.set("ext4_host_disk_blocks", len(disk) // BLOCK)
        self.set("ext4_host_disk_budget", 1 << 40)
        self.mount(memory)

    def set(self, name, value):
        self.records[name].value = value

    def get(self, name):
        return self.records[name].value

    def mount(self, memory):
        superblock = c.create_string_buffer(bytes(self.disk[SUPER:SUPER + 1024]), 1024)
        text = c.create_string_buffer(64)
        status = self.lib.ext4_boot_read(superblock, len(self.disk) // 512, text)
        if status:
            raise Refused(status, hex(status))
        callback = lambda name: c.cast(getattr(self.lib, name), c.c_void_p).value
        namespace = self.records["ext4_namespace"]
        HEADER.pack_into(namespace, 0, self.arena_at, memory, 0, BLOCK, self.get("ext4_inode_count"), 1,
                         struct.unpack_from("<I", superblock, 0x64)[0], callback("ext4_host_read_inode"),
                         callback("ext4_host_copy_block"), 0, INODE_BYTES)
        assert self.lib.ext4_namespace_build(namespace) == 0

    def call(self, name, *arguments):
        """Make a system call. Strings and bytes go to the process's memory."""
        at, values = 0, []
        for argument in arguments:
            if isinstance(argument, (str, bytes)):
                data = argument.encode() + b"\0" if isinstance(argument, str) else argument
                c.memmove(self.user_at + at, data, len(data))
                argument, at = self.user_at + at, at + len(data) + 8 & -8
            values.append(argument & (1 << 64) - 1)
        rdi, rsi, rdx, r10, r8, r9 = values + [0] * (6 - len(values))
        frame = kernel_library.SyscallFrame(rax=CALLS[name], rdi=rdi, rsi=rsi, rdx=rdx, r10=r10, r8=r8, r9=r9,
                                          rip=0x401000, cs=0x23)
        self.lib.ext4_reclaim_at_syscall_boundary()
        assert self.lib.kernel_user_dispatch(c.byref(frame)) == 1, name
        result = c.c_int64(frame.rax).value
        if result < 0:
            raise OSError(-result, f"{name}{arguments!r}"[:200])
        return result

    def log(self):
        """The writes and flushes since the count of them was cleared."""
        entries = (Logged * LOGGED).in_dll(self.lib, "ext4_host_disk_log")
        count = self.get("ext4_host_disk_logged")
        assert count <= LOGGED
        return [(entry.block, entry.kind, bytes(entry.data)) for entry in entries[:count]]

    def read(self, path):
        fd = self.call("open", path, os.O_RDONLY)
        data = b""
        while count := self.call("read", fd, self.user_at, self.USER_BYTES):
            data += c.string_at(self.user_at, count)
        self.call("close", fd)
        return data


class Host:
    """The same calls on a directory of the host. Modes and owners are only
    noted, so that any user can run the tests."""

    def __init__(self, root):
        self.root, self.noted = root, {}

    def path(self, name):
        return os.path.join(self.root, name.lstrip("/"))

    def attributes(self, path):
        info = os.lstat(path)
        return self.noted.get(info.st_ino, (info.st_mode, info.st_uid, info.st_gid))

    def created(self, path, kind, mode):
        self.noted[os.lstat(path).st_ino] = (kind | mode, 0, 0)

    def tree(self):
        return tree(self.root, self.attributes)

    def loses_name(self, path):
        """The host can use the number of a file without names for another one."""
        if os.path.lexists(path):
            info = os.lstat(path)
            if stat.S_ISDIR(info.st_mode) or info.st_nlink == 1:
                return info.st_ino
        return None

    def call(self, name, *arguments):
        paths = {"open": 1, "truncate": 1, "rename": 2, "mkdir": 1, "rmdir": 1, "link": 2, "unlink": 1,
                 "chmod": 1, "lchown": 1}.get(name, 0)
        arguments = [self.path(value) if place < paths else value for place, value in enumerate(arguments)]
        if name in ("fsync", "sync"):
            return 0
        if name == "pwrite":
            return os.pwrite(arguments[0], arguments[1], arguments[3])
        if name == "symlink":
            path = self.path(arguments[1])
            os.symlink(arguments[0], path)
            return self.created(path, stat.S_IFLNK, 0o777)
        path = arguments[0]
        if name == "open":
            new = not os.path.lexists(path)
            fd = os.open(path, arguments[1], 0o600)
            if new:
                self.created(path, stat.S_IFREG, arguments[2])
            return fd
        if name == "mkdir":
            os.mkdir(path, 0o700)
            return self.created(path, stat.S_IFDIR, arguments[1])
        if name in ("chmod", "lchown"):
            mode, *owner = self.attributes(path)
            if name == "chmod":
                mode = stat.S_IFMT(mode) | arguments[1]
            else:
                owner = arguments[1:]
            self.noted[os.lstat(path).st_ino] = (mode, *owner)
            return 0
        lost = None
        if name in ("unlink", "rmdir", "rename") and not (name == "rename" and os.path.lexists(arguments[1])
                                                          and os.path.samestat(*map(os.lstat, arguments))):
            lost = self.loses_name(arguments[-1])
        result = getattr(os, name)(*arguments)
        self.noted.pop(lost, None)
        return result


def tree(root, attributes, unlock=False):
    """Everything in a directory: names, metadata and contents."""
    found = {}
    for directory, names, files in os.walk(root):
        for name in names + files:
            path = os.path.join(directory, name)
            kind = stat.S_IFMT(os.lstat(path).st_mode)
            contents = None
            if kind == stat.S_IFLNK:
                contents = os.readlink(path).encode()
            elif unlock:
                os.chmod(path, 0o700)
            if kind == stat.S_IFREG:
                contents = Path(path).read_bytes()
            found[os.path.relpath(path, root)] = (*attributes(path), contents)
    found.pop("lost+found", None)
    return found


@unittest.skipUnless(all(map(shutil.which, ("mkfs.ext4", "e2fsck", "debugfs"))), "e2fsprogs is unavailable")
class SaveFixture(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.lib = lib = kernel_library.load()
        lib.ext4_boot_read.argtypes = [c.c_void_p, c.c_uint64, c.c_void_p]
        lib.ext4_boot_read.restype = c.c_uint32
        lib.ext4_host_prepare_writer.argtypes = [c.c_bool]
        lib.ext4_host_save_a_little.restype = c.c_bool
        lib.kernel_user_dispatch.restype = c.c_uint32
        lib.ext4_namespace_build.argtypes = [c.c_void_p]

    def setUp(self):
        work = tempfile.TemporaryDirectory(prefix="project-rust-writeback-")
        self.addCleanup(work.cleanup)
        self.work = Path(work.name)
        self.shadow = self.work / "shadow"
        self.shadow.mkdir()
        (self.shadow / "hello.txt").write_bytes(b"Hello from the Project Rust ext4 test image.\n")
        os.chmod(self.shadow / "hello.txt", 0o644)
        self.host = Host(str(self.shadow))

    def format(self, megabytes=16, *options, index=False):
        path = self.work / "new.img"
        subprocess.run(["mkfs.ext4", "-q", "-F", "-b", str(BLOCK), "-I", "256", *options,
                        "-d", str(self.shadow), str(path), f"{megabytes}M"], check=True, capture_output=True)
        if index:
            subprocess.run(["e2fsck", "-fyD", str(path)], capture_output=True)
        return bytearray(path.read_bytes())

    def start(self, disk, **options):
        self.system = System(self, self.lib, disk, **options)
        return self.system

    def image(self, disk):
        path = self.work / "disk.img"
        path.write_bytes(disk)
        return path

    def check(self, disk, message=""):
        """e2fsck finds nothing wrong, before and after it replays the journal."""
        path = self.image(disk)
        for options in ("-fp", "-fn"):
            result = subprocess.run(["e2fsck", options, str(path)], capture_output=True, timeout=60)
            output = (result.stdout + result.stderr).decode(errors="replace")
            clean = result.returncode == 0 or (options == "-fp" and result.returncode == 1
                                               and "recovering journal" in output
                                               and output.count("\n") <= 2)
            self.assertTrue(clean, f"{message} {options}: {result.returncode}\n{output}")
        return path

    def contents(self, disk):
        path = self.image(disk)
        out = self.work / "out"
        shutil.rmtree(out, ignore_errors=True)
        out.mkdir()
        subprocess.run(["debugfs", "-R", f"rdump / {out}", str(path)], check=True, capture_output=True)
        # What a normal user extracts belongs to that user.
        noted, commands = {}, self.work / "commands"
        found = tree(out, lambda path: (), unlock=True)
        directories = [out] + [out / name for name in found if not (out / name).is_symlink() and (out / name).is_dir()]
        names = ["/" + str(path.relative_to(out)).strip(".") for path in directories]
        commands.write_text("".join(f'ls -p "{name}"\n' for name in names))
        result = subprocess.run(["debugfs", "-f", str(commands), str(path)], check=True, capture_output=True, text=True)
        for name, part in zip(names, result.stdout.split("debugfs: ls -p ")[1:], strict=True):
            for line in part.splitlines():
                fields = line.split("/")
                if len(fields) == 8 and fields[0] == "":
                    _, _, mode, uid, gid, entry, _, _ = fields
                    noted[os.path.join(name, entry)[1:]] = (int(mode, 8), int(uid), int(gid))
        return {name: (*noted[name], value[0]) for name, value in found.items()}

    def both(self, name, *arguments):
        """Make a call in both places, which must agree."""
        results = []
        for place in (self.host, self.system):
            try:
                results.append(place.call(name, *arguments) or 0)
            except OSError as error:
                results.append(-error.errno)
        if name not in ("open",):
            self.assertEqual(*results, (name, arguments[:1], arguments[1:2] if name == "rename" else ""))
        return results

    def assert_saved(self, disk, message=""):
        self.maxDiff = 2000
        self.check(disk, message)
        found, expected = self.contents(disk), self.host.tree()
        self.assertEqual(sorted(found), sorted(expected), message)
        for name, value in expected.items():
            if stat.S_ISLNK(value[0]):
                self.assertEqual(found[name][1:], value[1:], (message, name))
            else:
                self.assertEqual(found[name][:3], value[:3], (message, name))
                self.assertTrue(found[name][3] == value[3], (message, name, "contents"))

    def assert_readable(self, message):
        """The kernel itself reads what it has saved."""
        for directory, _, files in os.walk(self.shadow):
            for name in files:
                path = Path(directory, name)
                if not path.is_symlink():
                    data = self.system.read("/" + str(path.relative_to(self.shadow)))
                    self.assertTrue(data == path.read_bytes(), (message, name))

    def write(self, path, data, offset=0, flags=os.O_CREAT):
        host, own = self.both("open", path, os.O_RDWR | flags, 0o644)
        self.assertGreaterEqual(min(host, own), 0, path)
        try:
            for start in range(0, len(data), System.USER_BYTES // 2):
                part = data[start:start + System.USER_BYTES // 2]
                self.assertEqual(self.system.call("pwrite", own, part, len(part), offset + start), len(part))
                os.pwrite(host, part, offset + start)
        finally:
            os.close(host)
            self.system.call("close", own)

    def save(self):
        self.assertEqual(self.system.call("sync"), 0)


class SaveTests(SaveFixture):
    def test_every_kind_of_change_is_saved(self):
        for name in ("a", "b", "deep"):
            (self.shadow / name).mkdir()
        (self.shadow / "a/old").write_bytes(os.urandom(50_000))
        (self.shadow / "a/gone").write_bytes(b"x" * 9000)
        (self.shadow / "a/moved").write_bytes(b"y" * 9000)
        os.symlink("old", self.shadow / "a/link")
        disk = self.format()
        self.start(disk)
        self.write("/a/old", b"in the middle", 20_000)
        self.write("/a/old", b"at the end", 90_001)
        self.write("/new", os.urandom(300_000))
        self.write("/empty", b"")
        self.both("mkdir", "/deep/one", 0o751)
        self.both("mkdir", "/deep/one/two", 0o755)
        self.write("/deep/one/two/file", b"deep")
        self.both("symlink", "x" * 59, "/short")
        self.both("symlink", "y" * 60, "/long")
        self.both("unlink", "/a/gone")
        self.both("unlink", "/a/link")
        self.both("rename", "/a/moved", "/b/here")
        self.both("rename", "/deep/one", "/b/one")
        self.both("link", "/new", "/b/another")
        self.both("rmdir", "/deep")
        self.both("chmod", "/new", 0o600)
        self.both("lchown", "/b/here", 1000, 70_000)
        self.save()
        self.assert_saved(disk)
        writes = self.system.get("ext4_host_disk_write_count")
        self.save()
        self.assertEqual(self.system.get("ext4_host_disk_write_count"), writes)
        # The next start finds it all.
        self.start(disk)
        for path in ("/new", "/b/one/two/file", "/a/old", "/b/here"):
            self.assertEqual(self.system.read(path), (self.shadow / path[1:]).read_bytes(), path)


class Changes:
    """Random calls, which mostly succeed because they know the files."""

    def __init__(self, test, seed, largest=60_000):
        self.test, self.random, self.largest = test, random.Random(seed), largest
        self.count = 0
        self.open = []

    def names(self, kind):
        root = str(self.test.shadow)
        found = ["/"] if kind == "directories" else []
        for directory, names, files in os.walk(root):
            for name in {"directories": names, "files": files}[kind]:
                path = os.path.join(directory, name)
                if kind == "directories" or not os.path.islink(path):
                    found.append(path[len(root):])
        return sorted(name for name in found if name not in ("/hello.txt", "/lost+found"))

    def close(self, both):
        os.close(both[0])
        self.test.system.call("close", both[1])

    def close_all(self):
        while self.open:
            self.close(self.open.pop())

    def new(self):
        self.count += 1
        name = f"n{self.count}" + "z" * self.random.choice((0, 3, 40, 200))
        return os.path.join(self.random.choice(self.names("directories")), name)

    def make(self):
        choice, test = self.random, self.test
        files, directories = self.names("files"), self.names("directories")[1:]
        kind = choice.choice("create write write append truncate truncate unlink rename rename replace mkdir "
                             "rmdir link symlink chmod lchown move open use use close".split())
        data = choice.randbytes(1) * 3 + choice.randbytes(choice.choice((0, 9, 5000, self.largest)))
        if kind == "create" or not files:
            test.write(self.new(), data)
        elif kind == "write":
            path = choice.choice(files)
            test.write(path, data, choice.randrange(self.largest * 2))
        elif kind == "append":
            path = choice.choice(files)
            test.write(path, data, os.path.getsize(test.host.path(path)))
        elif kind == "truncate":
            test.both("truncate", choice.choice(files), choice.randrange(self.largest * 2))
        elif kind == "unlink":
            test.both("unlink", choice.choice(files))
        elif kind == "open" and len(self.open) < 4:
            # An open file can lose its name and still change.
            path = choice.choice(files + [self.new()])
            both = test.both("open", path, os.O_RDWR | os.O_CREAT, 0o600)
            test.assertGreaterEqual(min(both), 0)
            self.open.append(both)
        elif kind == "use" and self.open:
            host, own = choice.choice(self.open)
            offset = choice.randrange(self.largest * 2)
            os.pwrite(host, data, offset)
            test.assertEqual(test.system.call("pwrite", own, data, len(data), offset), len(data))
        elif kind == "close" and self.open:
            self.close(self.open.pop())
        elif kind == "rename":
            test.both("rename", choice.choice(files), self.new())
        elif kind == "replace":
            # What programs do so that a file is always complete.
            path = self.new()
            test.write(path, data)
            test.both("rename", path, choice.choice(files))
        elif kind == "move" and directories:
            test.both("rename", choice.choice(directories), self.new())
        elif kind == "mkdir":
            test.both("mkdir", self.new(), 0o755)
        elif kind == "rmdir" and directories:
            test.both("rmdir", choice.choice(directories))
        elif kind == "link":
            test.both("link", choice.choice(files), self.new())
        elif kind == "symlink":
            test.both("symlink", "t" * choice.choice((3, 59, 60, 300)), self.new())
        elif kind == "chmod":
            test.both("chmod", choice.choice(files + directories), choice.randrange(0o1000))
        elif kind == "lchown":
            test.both("lchown", choice.choice(files), choice.randrange(70_000), choice.randrange(70_000))


class RandomTests(SaveFixture):
    def test_random_changes(self):
        for seed in range(SEEDS):
            with self.subTest(seed=seed):
                self.setUp()
                disk = self.format()
                self.start(disk)
                changes = Changes(self, seed)
                for turn in range(12):
                    for _ in range(changes.random.randrange(40)):
                        changes.make()
                        # A save goes on between the calls.
                        for _ in range(changes.random.choice((0, 0, 1, 4, 30))):
                            self.lib.ext4_host_save_a_little()
                    self.save()
                    self.assert_saved(disk, f"seed {seed} turn {turn}")
                    self.assert_readable(f"seed {seed} turn {turn}")
                    if changes.random.random() < 0.3:
                        changes.close_all()
                        self.start(disk)
                changes.close_all()


class PowerCutTests(SaveFixture):
    def assert_either(self, disk, before, after, message):
        """The disk has all changes or none. Only contents that were written
        in place can be new without the rest."""
        old, new = before[0], after[0]
        found = self.contents(disk)
        links = {name for name, value in found.items() if stat.S_ISLNK(value[0])}
        plain = lambda state: {name: value[1:3] if name in links else value[:3] for name, value in state.items()}
        if plain(found) == plain(new):
            for name, value in new.items():
                self.assertTrue(found[name][3] == value[3], (message, name))
            return "after"
        self.assertEqual(plain(found), plain(old), message)
        for name, value in old.items():
            own, data = found[name][3], value[3]
            if own == data:
                continue
            self.assertEqual(len(own), len(data), (message, name))
            changed = after[1].get(before[2][name], b"")
            for at in range(0, len(own), BLOCK):
                part = own[at:at + BLOCK]
                self.assertIn(part, (data[at:at + BLOCK], changed[at:at + BLOCK].ljust(BLOCK, b"\0")[:len(part)]),
                              (message, name, at))
        return "before"

    def state(self):
        found = self.host.tree()
        numbers = {name: os.lstat(self.shadow / name).st_ino for name in found}
        return found, {numbers[name]: value[3] for name, value in found.items() if value[3]}, numbers

    def cut(self, base, log, end, choice):
        """The disk if the power goes off before this entry of the log. A durable
        write counts once it has ended, any other once a flush has."""
        disk = bytearray(base)
        flushed, ended = (max((at for at in range(end) if log[at][1] in kinds), default=0)
                          for kinds in ((2,), (2, 3)))
        for at, (block, kind, data) in enumerate(log[:end]):
            if kind < 2 and (at < (ended if kind else flushed) or choice.random() < 0.5):
                disk[block * BLOCK:(block + 1) * BLOCK] = data
        return disk

    def test_the_power_goes_off_at_any_moment(self):
        outcomes = set()
        for seed in range(SEEDS):
            self.setUp()
            disk = self.format()
            self.start(disk)
            changes = Changes(self, seed, 20_000)
            for _ in range(20):
                changes.make()
            self.save()
            before, base = self.state(), bytes(disk)
            self.system.set("ext4_host_disk_logged", 0)
            for _ in range(changes.random.randrange(1, 25)):
                changes.make()
            self.save()
            after, log = self.state(), self.system.log()
            changes.close_all()
            ends = changes.random.sample(range(len(log) + 1), min(len(log) + 1, CUTS))
            for end in {*ends, len(log)}:
                message = f"seed {seed}, {end} of {len(log)}"
                half = self.cut(base, log, end, changes.random)
                self.check(half, message)
                first = self.assert_either(Path(self.work / "disk.img").read_bytes(), before, after, message)
                # The kernel's own start does the same as e2fsck.
                self.start(half)
                self.assertEqual(self.contents(half) and self.assert_either(half, before, after, message), first)
                if not struct.unpack_from("<I", half, SUPER + 0xE8)[0]:
                    # Without a look at the list of deleted files, e2fsck
                    # does not understand their inodes.
                    result = subprocess.run(["e2fsck", "-fn", str(self.work / "disk.img")], capture_output=True)
                    self.assertEqual(result.returncode, 0, (message, result.stdout.decode()))
                self.system.call("mkdir", "/afterwards", 0o700)
                self.save()
                self.check(half, message)
                outcomes.add(first)
        self.assertEqual(outcomes, {"before", "after"})


class LimitTests(SaveFixture):
    def test_an_open_file_without_a_name_goes_when_it_is_closed(self):
        (self.shadow / "file").write_bytes(b"x" * 30_000)
        disk = self.format()
        system = self.start(disk)
        fd = system.call("open", "/file", os.O_RDWR)
        self.both("unlink", "/file")
        self.save()
        orphans = lambda: struct.unpack_from("<I", disk, SUPER + 0xE8)[0]
        free = lambda: struct.unpack_from("<I", disk, SUPER + 0x0C)[0]
        self.assertNotEqual(orphans(), 0)
        before = free()
        cut = bytes(disk)
        self.assertEqual(system.call("pread", fd, system.user_at, 100, 0), 100)
        self.assertEqual(c.string_at(system.user_at, 100), b"x" * 100)
        system.call("pwrite", fd, b"new", 3, 0)
        self.save()
        system.call("close", fd)
        self.lib.ext4_host_look_for_orphans()
        self.save()
        self.assertEqual((orphans(), free() - before), (0, 8))
        self.assert_saved(disk)
        # After a power cut, the next save frees it.
        disk = bytearray(cut)
        self.start(disk)
        self.both("mkdir", "/other", 0o755)
        self.save()
        self.assertEqual((orphans(), free() - before), (0, 7))
        self.assert_saved(disk)

    def test_an_open_file_that_lost_its_name_before_a_save_is_never_on_the_disk(self):
        disk = self.format()
        system = self.start(disk)
        fd = system.call("open", "/temporary", os.O_RDWR | os.O_CREAT, 0o600)
        system.call("unlink", "/temporary")
        for turn in range(3):
            system.call("pwrite", fd, b"%d" % turn * 9000, 9000, turn * 9000)
            self.save()
            self.assertEqual(system.call("pread", fd, system.user_at, 9000, turn * 9000), 9000)
            self.assertEqual(c.string_at(system.user_at, 9000), b"%d" % turn * 9000)
            self.assert_saved(disk)
        system.call("close", fd)
        self.write("/file", b"after it")
        self.save()
        self.assert_saved(disk)

    def test_what_is_only_in_memory_stays_off_the_disk(self):
        (self.shadow / "dev/shm/before").mkdir(parents=True)
        disk = self.format()
        system = self.start(disk)
        for turn in range(2):
            for path in ("/dev/shm/a", "/dev/shm/a/b", "/dev/shm/gone"):
                system.call("mkdir", path, 0o755)
            for path in ("/dev/shm/file", "/dev/shm/a/b/file"):
                fd = system.call("open", path, os.O_RDWR | os.O_CREAT, 0o644)
                system.call("pwrite", fd, b"memory", 6, 0)
                system.call("close", fd)
            system.call("symlink", "b/file", "/dev/shm/a/link")
            self.write(f"/{turn}", b"disk")
            self.save()
            self.assert_saved(disk)
            system.call("rename", "/dev/shm/a/b", "/dev/shm/b")
            system.call("rename", "/dev/shm/file", "/dev/shm/a/file")
            system.call("rmdir", "/dev/shm/gone")
            for old, new in (("/dev/shm/b", "/b"), (f"/{turn}", "/dev/shm/a/0"), ("/dev/shm/before", "/dev/shm/a/0")):
                with self.assertRaises(OSError) as error:
                    system.call("rename", old, new)
                self.assertEqual(error.exception.errno, errno.EXDEV)
            self.save()
            self.assert_saved(disk)
            self.assertEqual(system.read("/dev/shm/b/file"), b"memory")
            self.assertEqual(system.read("/dev/shm/a/file"), b"memory")
            system = self.start(disk)

    def test_a_full_disk_is_reported_and_recovers(self):
        disk = self.format(4)
        system = self.start(disk)
        self.write("/small", b"small")
        self.save()
        self.write("/large", os.urandom(4 << 20))
        self.write("/later", b"later")
        with self.assertRaises(OSError) as caught:
            system.call("sync")
        self.assertEqual(caught.exception.errno, ENOSPC)
        self.check(disk)
        self.assertEqual(self.contents(disk)["small"][3], b"small")
        self.both("unlink", "/large")
        self.save()
        self.assert_saved(disk)

    def test_many_changes_on_a_full_disk_leave_room_to_read(self):
        for number in range(300):
            (self.shadow / f"old{number}").write_bytes(b"%d" % number)
        disk = self.format(4, "-N", "4096")
        system = self.start(disk)
        made = 0
        with self.assertRaises(OSError) as caught:
            while made < 3000:
                system.call("mkdir", f"/d{made}", 0o755)
                self.host.call("mkdir", f"/d{made}", 0o755)
                made += 1
        self.assertEqual(caught.exception.errno, ENOSPC)
        for number in range(300):
            self.assertEqual(system.read(f"/old{number}"), b"%d" % number)
        with self.assertRaises(OSError) as caught:
            system.call("link", "/old1", "/another")
        self.assertEqual(caught.exception.errno, ENOSPC)
        for number in range(made - 1300, made):
            self.both("rmdir", f"/d{number}")
        self.both("mkdir", "/new", 0o755)
        self.both("link", "/old1", "/another")
        self.save()
        self.assert_saved(disk)

    def test_room_from_deleted_files_is_used_in_the_same_save(self):
        (self.shadow / "old").write_bytes(b"o" * 2_000_000)
        disk = self.format(4)
        self.start(disk)
        self.both("unlink", "/old")
        self.write("/new", os.urandom(2_000_000))
        self.save()
        self.assert_saved(disk)

    def test_an_error_of_the_device_is_final(self):
        disk = self.format()
        system = self.start(disk)
        self.write("/file", b"data")
        system.set("ext4_host_disk_budget", 3)
        for name in ("sync", "sync"):
            with self.assertRaises(OSError) as caught:
                system.call(name)
            self.assertEqual(caught.exception.errno, EIO)
        self.assertEqual(system.read("/file"), b"data")

    def test_long_files_in_many_pieces(self):
        disk = self.format(64)
        self.start(disk, memory=1 << 26)
        self.write("/whole", os.urandom(1 << 20) * 20)
        for block in range(0, 3000, 2):
            self.write("/pieces", bytes([block % 250 + 1]) * BLOCK, block * BLOCK)
        self.save()
        self.assert_saved(disk, "pieces")
        self.start(disk, memory=1 << 26)
        self.write("/pieces", b"filled" * 1000, 1001 * BLOCK)
        self.both("truncate", "/pieces", 1500 * BLOCK + 5)
        self.save()
        self.assert_saved(disk, "shorter")
        self.both("unlink", "/pieces")
        self.both("truncate", "/whole", 0)
        self.save()
        self.assert_saved(disk, "gone")

    def test_files_that_are_longer_than_the_memory(self):
        memory, length = 1 << 23, 60 << 20
        rand = random.Random(4)
        (self.shadow / "old").write_bytes(rand.randbytes(20 << 20))
        disk = self.format(256)
        self.start(disk, memory=memory)
        self.write("/new", rand.randbytes(length))
        self.write("/old", b"changed", (10 << 20) + 5)
        self.write("/hole", b"far away", 100 << 20)
        self.save()
        self.assert_readable("in parts")
        self.assert_saved(disk, "long")
        self.start(disk, memory=memory)
        self.assert_readable("from the disk")
        self.both("truncate", "/new", (30 << 20) + 77)
        self.both("truncate", "/new", 40 << 20)
        self.both("truncate", "/old", 3)
        self.assert_readable("shorter")
        self.write("/old", b"more", 9000)
        self.both("rename", "/new", "/moved")
        self.save()
        self.assert_saved(disk, "shorter")
        self.both("truncate", "/moved", 0)
        self.both("unlink", "/hole")
        self.save()
        self.assert_saved(disk, "gone")

    def test_files_beyond_four_gibibytes(self):
        gib = 1 << 30
        disk = self.format(64)
        system = self.start(disk, memory=1 << 23)
        texts = {5: b"low", 4 * gib - 3: b"across the border", 4 * gib + 5: b"same place",
                 200 * gib + 7: b"the far end"}
        end = 200 * gib + 18

        def look(message, size):
            fd = system.call("open", "/far", os.O_RDONLY)
            self.assertEqual(system.call("lseek", fd, 0, os.SEEK_END), size, message)
            for place in [*texts, gib, 4 * gib + 4096, size - 2]:
                wanted = bytearray(20)
                for at, text in texts.items():
                    for index, byte in enumerate(text):
                        if 0 <= at + index - place < 20:
                            wanted[at + index - place] = byte
                count = system.call("pread", fd, system.user_at, 20, place)
                self.assertEqual(count, max(0, min(20, size - place)), message)
                self.assertEqual(c.string_at(system.user_at, count), wanted[:count], (message, place))
            system.call("close", fd)

        def change(name, *arguments):
            fd = system.call("open", "/far", os.O_RDWR | os.O_CREAT, 0o600)
            system.call(name, fd, *arguments)
            system.call("close", fd)

        def saved(size):
            self.save()
            path = self.check(disk, size)
            result = subprocess.run(["debugfs", "-R", "stat /far", str(path)], capture_output=True, text=True)
            self.assertRegex(result.stdout, rf"Size: {size}\n")

        for at, text in texts.items():
            change("pwrite", text, len(text), at)
        look("in parts", end)
        saved(end)
        look("saved", end)
        system = self.start(disk, memory=1 << 23)
        look("from the disk", end)
        change("ftruncate", 4 * gib + 7)
        texts = {at: text[:4 * gib + 7 - at] for at, text in texts.items() if at < 4 * gib + 7}
        look("shorter", 4 * gib + 7)
        saved(4 * gib + 7)
        change("ftruncate", 4 * gib + 100)
        look("longer again", 4 * gib + 100)
        saved(4 * gib + 100)
        system = self.start(disk, memory=1 << 23)
        look("from the disk again", 4 * gib + 100)
        system.call("unlink", "/far")
        self.save()
        self.check(disk, "gone")

    def test_random_changes_of_long_files(self):
        rand = random.Random(17)
        (self.shadow / "old").write_bytes(rand.randbytes(12 << 20))
        disk = self.format(64)
        self.start(disk, memory=1 << 23)
        names = ["/old", "/one", "/two"]
        for step in range(1500):
            name, place = rand.choice(names), rand.randrange(14 << 20)
            action = rand.random()
            if action < 0.8:
                size = rand.choice((1, 100, BLOCK, 5 * BLOCK, 300_000))
                place = place & -BLOCK if rand.random() < 0.5 else place
                self.write(name, rand.randbytes(size), place)
            elif action < 0.87 and (self.shadow / name[1:]).exists():
                self.both("truncate", name, rand.choice((0, place, place & -BLOCK)))
            elif action < 0.89 and (self.shadow / name[1:]).exists():
                self.both("unlink", name)
            # Changes and reads happen while a save goes on.
            for _ in range(rand.choice((0, 0, 1, 3, 30))):
                self.lib.ext4_host_save_a_little()
            if step % 10 == 0:
                self.assert_readable(step)
            if step % 300 == 299:
                self.save()
                self.assert_saved(disk, step)
                self.start(disk, memory=1 << 23)

    def test_a_long_file_is_read_at_any_moment_of_a_save(self):
        rand = random.Random(5)
        disk = self.format(64)
        self.start(disk, memory=1 << 26)
        blocks = 6000
        for block in range(0, blocks, 2):
            self.write("/file", bytes([block % 250 + 1]) * BLOCK, block * BLOCK)
        self.save()
        system = self.start(disk, memory=1 << 23)
        fd = system.call("open", "/file", os.O_RDWR)
        path = self.shadow / "file"
        for _ in range(3):
            for block in rand.sample(range(1, blocks, 2), 40):
                self.write("/file", bytes([block % 250 + 2]) * BLOCK, block * BLOCK)
            expected, goes_on = path.read_bytes(), True
            while goes_on:
                goes_on = self.lib.ext4_host_save_a_little()
                for place in rand.sample(range(0, len(expected), BLOCK), 200):
                    self.assertEqual(system.call("pread", fd, system.user_at, BLOCK, place), BLOCK)
                    self.assertTrue(c.string_at(system.user_at, BLOCK) == expected[place:place + BLOCK], place)
        system.call("close", fd)
        self.save()
        self.assert_saved(disk)

    def test_a_long_file_on_a_full_disk(self):
        disk = self.format(32)
        system = self.start(disk, memory=1 << 23)
        self.write("/small", b"small")
        self.save()
        fd = system.call("open", "/long", os.O_RDWR | os.O_CREAT, 0o644)
        part, written = os.urandom(1 << 16), 0
        with self.assertRaises(OSError) as caught:
            while written < 64 << 20:
                written += system.call("pwrite", fd, part, len(part), written)
        self.assertEqual(caught.exception.errno, ENOSPC)
        for place in range(0, written, 1 << 20):
            self.assertEqual(system.call("pread", fd, system.user_at, len(part), place), len(part))
            self.assertEqual(c.string_at(system.user_at, len(part)), part)
        self.check(disk)
        system.call("ftruncate", fd, 1 << 21)
        self.write("/other", b"other")
        system.call("close", fd)
        self.save()
        self.check(disk)
        found = self.contents(disk)
        self.assertEqual((found["small"][3], found["other"][3]), (b"small", b"other"))
        self.assertTrue(found["long"][3] == part * 32)

    def test_a_large_directory_loses_its_index(self):
        for number in range(1500):
            (self.shadow / f"a-long-name-of-a-file-{number}").write_bytes(b"")
        disk = self.format(16, index=True)
        self.start(disk)
        self.assertIn(b"Root node dump", subprocess.run(["debugfs", "-R", "htree_dump /", str(self.image(disk))],
                                               capture_output=True).stdout)
        for number in range(0, 1500, 7):
            self.both("unlink", f"/a-long-name-of-a-file-{number}")
        for number in range(300):
            self.write(f"/another-long-name-of-a-file-{number}", b"%d" % number)
        self.save()
        self.assert_saved(disk)

    def test_more_files_than_memory_has_room_for(self):
        disk = self.format(64, "-N", "4096")
        self.start(disk, memory=1 << 23)
        for number in range(2 * NODES):
            if number % 50 == 0:
                self.both("mkdir", f"/d{number}", 0o755)
            self.write(f"/d{number // 50 * 50}/f{number}", bytes([number % 251]) * (number * 37 % 50_000))
        self.save()
        self.assert_saved(disk)
        for number in range(0, 2 * NODES, 3):
            path = f"/d{number // 50 * 50}/f{number}"
            self.assertEqual(self.system.read(path), (self.shadow / path[1:]).read_bytes())

    def test_groups_that_were_never_used(self):
        disk = self.format(400, "-g", "8192")
        self.start(disk, memory=1 << 26)
        for number in range(3):
            self.write(f"/{number}", os.urandom(1 << 20) * 20)
        self.save()
        self.assert_saved(disk)

    def test_other_layouts(self):
        for options in (("-O", "^has_journal"), ("-O", "^64bit"), ("-O", "^flex_bg"), ("-O", "^resize_inode"),
                        ("-E", "lazy_itable_init=1"), ("-J", "size=4")):
            with self.subTest(options):
                self.setUp()
                disk = self.format(16, *options)
                self.start(disk)
                changes = Changes(self, 7)
                for _ in range(3):
                    for _ in range(30):
                        changes.make()
                    self.save()
                    self.assert_saved(disk)

    def test_a_layout_that_cannot_be_written_stays_as_it_is(self):
        for options in (("-O", "^metadata_csum"), ("-O", "quota")):
            with self.subTest(options):
                self.setUp()
                disk = self.format(16, *options)
                before = bytes(disk)
                system = self.start(disk)
                self.write("/file", b"in memory")
                with self.assertRaises(OSError) as caught:
                    system.call("sync")
                self.assertEqual(caught.exception.errno, EOPNOTSUPP)
                self.assertEqual(system.read("/file"), b"in memory")
                self.assertEqual(bytes(disk), before)


SEEDS = int(os.environ.get("SEEDS", 3))
CUTS = int(os.environ.get("CUTS", 25))


if __name__ == "__main__":
    unittest.main()
