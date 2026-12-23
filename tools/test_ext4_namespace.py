"""System calls on the files of the ext4 namespace."""

import ctypes as c
import struct
import unittest

import rust_harness

READ_INODE = c.CFUNCTYPE(c.c_void_p, c.c_uint32)
COPY_BLOCK = c.CFUNCTYPE(c.c_int, c.c_void_p, c.c_uint32, c.c_void_p)
# What a row has to save, as in kernel/rust/src/fs/ext4_rows.rs.
DATA, METADATA, WHOLE = 1, 2, 4
HEADER = struct.Struct("<QIIIIIIQQII")
ROW = struct.Struct("<IIIIIIQQQQII")
TIMES = struct.Struct("<qQqQqQ")
# The most memory that the kernel uses for the contents of files.
SNAPSHOT_BYTES = 256 * 1024 * 1024
NODES = 512  # The files whose metadata is in memory at once.
CONTEXT_SIZE = HEADER.size + NODES * (ROW.size + TIMES.size)


def inode(mode, size, *, link=None, blocks=8, flags=0x80000, nlink=2):
    record = bytearray(128)
    struct.pack_into("<HHI", record, 0, mode, 0x1234, size)
    struct.pack_into("<HHII", record, 24, 0xABCD, nlink, blocks & 0xFFFFFFFF, flags)
    struct.pack_into("<HHHH", record, 116, blocks >> 32, 0, 0x5678, 0x4321)
    if link is not None:
        record[40:40 + len(link)] = link
    return bytes(record)


def directory(number, parent, *children, size=4096, filetype=True):
    block = bytearray(size)
    offset = 0
    entries = [(number, b".", 2), (parent, b"..", 2), *children]
    for i, (ino, name, kind) in enumerate(entries):
        length = (8 + len(name) + 3) & ~3 if i + 1 < len(entries) else size - offset
        struct.pack_into("<IHBB", block, offset, ino, length, len(name), kind if filetype else 0)
        block[offset + 8:offset + 8 + len(name)] = name
        offset += length
    return bytes(block)


class SnapshotIOFixture(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.lib = rust_harness.load()

    def record(self, typ, name):
        data = typ.in_dll(self.lib, name)
        start, length = c.addressof(data), c.sizeof(data)
        self.addCleanup(c.memmove, start, c.string_at(start, length), length)
        c.memset(start, 0, length)
        return data

    def setUp(self):
        self.ns = self.record(c.c_ubyte * CONTEXT_SIZE, "ext4_namespace")
        self.free = self.record(c.c_ubyte * (SNAPSHOT_BYTES // 1024), "ext4_snapshot_free_blocks")
        self.saved = self.record(c.c_uint32 * NODES, "ext4_snapshot_capacities")
        self.state = self.record(c.c_uint8, "kernel_user_snapshot_dirty")
        self.dirty = self.record(c.c_uint8 * NODES, "ext4_snapshot_dirty_rows")
        self.hz = self.record(c.c_uint64, "kernel_tsc_hz")
        self.epoch = self.record(c.c_uint64, "kernel_boot_epoch_seconds")
        self.tsc = self.record(c.c_uint64, "kernel_tsc_base")
        self.arena = (c.c_uint8 * (4 * 1024 * 1024))()
        self.base = c.addressof(self.arena)
        self.row = c.addressof(self.ns) + HEADER.size + ROW.size
        self.used = c.c_uint32.from_buffer(self.ns, 12)

    def install_roots(self):
        self.process = self.record(c.c_uint64 * 13, "kernel_elf64_process_state")
        self.process[1], self.process[11] = 0x3000, 0x1000
        self.switches = self.record(c.c_uint32, "ext4_host_switch_count")
        self.trace = self.record(c.c_uint64 * 16, "ext4_host_switch_trace")

    def assert_root_pairs(self, pairs):
        self.assertEqual(self.switches.value, 2 * pairs)
        self.assertEqual(self.trace[:2 * pairs], [0x1000, 0x3000] * pairs)

    def original(self, size, *, kind=1, block=1024, capacity=8192):
        self.reads = []
        self.missing = set()
        self.holes = set()
        self.blocks = {}
        mode = 0o040755 if kind == 2 else 0o100644
        self.disk_inode = c.create_string_buffer(inode(mode, size))

        @READ_INODE
        def load(number):
            self.reads.append(("inode", number, self.switches.value))
            return c.addressof(self.disk_inode) if number == 11 else None

        @COPY_BLOCK
        def transfer(pointer, logical, dest):
            self.reads.append(("block", logical, self.switches.value))
            if logical in self.missing:
                return -1
            if logical in self.holes:
                return 1
            data = self.blocks.get(logical, bytes([65 + logical]) * block)
            c.memmove(dest, data, block)
            return 0

        self.callbacks = load, transfer
        HEADER.pack_into(self.ns, 0, self.base, capacity, 0, block, 128, 1, 0,
                         c.cast(load, c.c_void_p).value,
                         c.cast(transfer, c.c_void_p).value, 2, 128)
        ROW.pack_into(self.ns, HEADER.size + ROW.size, 11, mode, 0, 0, 1, size,
                      8, 0, self.row, 21, kind, 1)
        self.data = c.c_uint64.from_address(self.row + 32)
        self.size = c.c_uint32.from_address(self.row + 20)


class SnapshotNamesFixture(SnapshotIOFixture):
    def setUp(self):
        super().setUp()
        self.install_roots()
        self.sparse = self.record(c.c_uint8, "ext4_namespace_sparse")
        self.original(5)
        self.root = self.row - ROW.size
        self.count = c.c_uint32.from_buffer(self.ns, 48)
        ROW.pack_into(self.ns, HEADER.size, 2, 0o040755, 0, 0, 2, 1024, 2,
                      self.base, self.root, 0, 2, 1)
        self.used.value = 1024
        self.parent = c.c_uint64.from_address(self.row + 40)
        self.parent.value = self.root
        self.entries((11, b"child", 1))

    def entries(self, *names):
        c.memmove(self.base, directory(2, 2, *names, size=1024), 1024)

    def evict(self):
        self.count.value = 1
        c.memset(self.row, 0, ROW.size)


class SnapshotMutationFixture(SnapshotNamesFixture):
    def setUp(self):
        super().setUp()
        self.record(c.c_uint32, "ext4_block_size").value = 1024
        self.record(c.c_uint32, "ext4_inode_count").value = 128
        self.record(c.c_uint32, "ext4_dirent_has_filetype").value = 1
        self.name = self.record(c.c_char * 256, "ext4_create_name")
        self.length = self.record(c.c_uint32, "ext4_create_name_length")
        self.record(c.c_uint8, "ext4_create_trailing")
        self.fsids = self.record(c.c_uint32 * 2, "kernel_user_fsids")
        self.caps = self.record(c.c_uint64, "kernel_user_test_effective_caps")
        self.record(c.c_uint32, "kernel_user_group_count")
        self.hz.value, self.epoch.value = 1 << 40, 100
        self.times = HEADER.size + NODES * ROW.size
        self.root_links = c.c_uint32.from_address(self.root + 16)
        self.links = c.c_uint32.from_address(self.row + 16)
        self.refs = c.c_uint32.from_address(self.row + 60)
        self.cookie = c.c_uint64.from_address(self.row + 48)
        self.cookie.value = 25
        self.basename(b"child")

    def basename(self, value):
        self.name.value = value
        self.length.value = len(value)

    def child_directory(self, *names, deferred=False):
        data = directory(11, 2, *names, size=1024)
        self.entries((11, b"child", 2))
        self.root_links.value = 3
        ROW.pack_into(self.ns, HEADER.size + ROW.size, 11, 0o040755, 0, 0, 2, 1024, 2,
                      0 if deferred else self.base + 1024, self.root, 25, 2, 1)
        self.disk_inode = c.create_string_buffer(inode(0o040755, 1024))
        self.blocks[0] = data
        if not deferred:
            c.memmove(self.base + 1024, data, 1024)
            self.used.value = 2048

    def snapshot(self):
        return (bytes(self.ns), bytes(self.arena[:8192]), self.state.value,
                bytes(self.saved), bytes(self.free), bytes(self.dirty))


class SnapshotPathFixture(SnapshotMutationFixture):
    @classmethod
    def setUpClass(cls):
        super().setUpClass()
        cls.dispatch = cls.lib.kernel_user_dispatch
        cls.dispatch.argtypes = [c.POINTER(rust_harness.SyscallFrame)]
        cls.dispatch.restype = c.c_uint32

    def syscall(self, number, arg0=0, arg1=0, arg2=0, arg3=0, arg4=0, arg5=0):
        frame = rust_harness.SyscallFrame(rax=number, rdi=arg0, rsi=arg1, rdx=arg2,
                                         r10=arg3, r8=arg4, r9=arg5, rip=0x401000, cs=0x23)
        before = bytes(frame)
        self.assertEqual(self.dispatch(frame), 1, number)
        result = c.c_int64(frame.rax).value
        frame.rax = number
        self.assertEqual(bytes(frame), before)
        return result

    def setUp(self):
        super().setUp()
        self.state.value = 1
        self.failed = self.record(c.c_uint8, "ext4_writeback_failed")
        self.mode = self.record(c.c_uint32, "ext4_root_mode")
        self.mode.value = 0o040755
        self.plan = self.record(c.c_ubyte * 848, "kernel_elf64_test_plan")
        self.cwd = self.record(c.c_uint64, "kernel_user_cwd_node")
        self.ids = self.record(c.c_uint32 * 6, "kernel_user_ids")
        self.record(c.c_uint64, "kernel_user_test_permitted_caps")
        self.fds = self.record(c.c_ubyte * 1024, "kernel_user_fd_xor")
        self.files = self.record(c.c_ubyte * (8 * 32), "kernel_user_ext4_files")
        self.trailing = c.c_uint8.in_dll(self.lib, "ext4_create_trailing")

    def map_segments(self, *spans):
        # ELF64_LOAD_PLAN and its 48-byte PT_LOAD records.
        struct.pack_into("<II", self.plan, 16, len(spans), 1)
        for index, (address, length, flags) in enumerate(spans):
            struct.pack_into("<QQQQIIQ", self.plan, 80 + 48 * index,
                             0, address, length, length, flags, 0, 1)

    def paths(self, *names):
        self.user_paths = [c.create_string_buffer(name) for name in names]
        self.map_segments(*((c.addressof(buf), c.sizeof(buf), 4) for buf in self.user_paths))
        return tuple(c.addressof(buf) for buf in self.user_paths)


class SnapshotUtimeSyscallTests(SnapshotPathFixture):
    @classmethod
    def setUpClass(cls):
        super().setUpClass()
        cls.utime = cls.lib.kernel_user_utime
        cls.utimes = cls.lib.kernel_user_utimes
        cls.futimesat = cls.lib.kernel_user_futimesat
        cls.utimensat = cls.lib.kernel_user_utimensat
        cls.utime.argtypes = [c.c_uint64, c.c_uint64]
        cls.utimes.argtypes = [c.c_uint64, c.c_uint64]
        cls.futimesat.argtypes = [c.c_uint64, c.c_uint64, c.c_uint64]
        cls.utimensat.argtypes = [c.c_uint64, c.c_uint64, c.c_uint64, c.c_uint64]
        for entry in (cls.utime, cls.utimes, cls.futimesat, cls.utimensat):
            entry.restype = c.c_int64

    def map_times(self, record):
        spans = [(c.addressof(buf), c.sizeof(buf), 4)
                 for buf in getattr(self, "user_paths", ())]
        self.map_segments(*spans, (c.addressof(record), c.sizeof(record), 4))
        return c.addressof(record)

    def timestamp_slot(self):
        node_start = c.addressof(self.ns) + 56
        index = (self.row - node_start) // 64
        return c.addressof(self.ns) + 56 + NODES * 64 + index * 48

    def open_ext4_file(self, fd=3, slot=4):
        self.fds[fd] = 0x08 | slot
        offset = slot * 32
        c.c_uint32.from_buffer(self.files, offset + 12).value = 1
        c.c_uint32.from_buffer(self.files, offset + 16).value = 1
        c.c_uint64.from_buffer(self.files, offset + 24).value = self.row

    def test_utime_and_utimes_write_seconds_and_convert_microseconds(self):
        (path,) = self.paths(b"child\0")
        utimbuf = (c.c_int64 * 2)(123, 456)
        self.assertEqual(self.utime(path, self.map_times(utimbuf)), 0)
        slot = self.timestamp_slot()
        self.assertEqual(c.c_uint64.from_address(slot).value, 123)
        self.assertEqual(c.c_uint64.from_address(slot + 8).value, 0)
        self.assertEqual(c.c_uint64.from_address(slot + 16).value, 456)
        self.assertEqual(c.c_uint64.from_address(slot + 24).value, 0)

        timeval = (c.c_int64 * 4)(789, 123456, 987, 654321)
        self.assertEqual(self.utimes(path, self.map_times(timeval)), 0)
        self.assertEqual(c.c_uint64.from_address(slot).value, 789)
        self.assertEqual(c.c_uint64.from_address(slot + 8).value, 123456000)
        self.assertEqual(c.c_uint64.from_address(slot + 16).value, 987)
        self.assertEqual(c.c_uint64.from_address(slot + 24).value, 654321000)

    def test_utimensat_applies_omit_and_explicit_values_and_marks_time_dirty(self):
        (path,) = self.paths(b"child\0")
        slot = self.timestamp_slot()
        c.c_uint64.from_address(slot).value = 11
        c.c_uint64.from_address(slot + 8).value = 12
        c.c_uint64.from_address(slot + 16).value = 13
        c.c_uint64.from_address(slot + 24).value = 14
        self.state.value = 2
        index = (self.row - (c.addressof(self.ns) + 56)) // 64
        self.dirty[index] = 0
        timespec = (c.c_uint64 * 4)(0, 0x3ffffffe, 345, 678)
        self.assertEqual(self.utimensat((1 << 64) - 100, path, self.map_times(timespec), 0), 0)
        self.assertEqual(c.c_uint64.from_address(slot).value, 11)
        self.assertEqual(c.c_uint64.from_address(slot + 8).value, 12)
        self.assertEqual(c.c_uint64.from_address(slot + 16).value, 345)
        self.assertEqual(c.c_uint64.from_address(slot + 24).value, 678)
        self.assertEqual(self.dirty[index], METADATA)
        self.assertEqual(self.state.value, 2)

    def test_utimensat_now_sentinels_update_both_timestamps(self):
        (path,) = self.paths(b"child\0")
        slot = self.timestamp_slot()
        timespec = (c.c_uint64 * 4)(0, 0x3fffffff, 0, 0x3fffffff)
        self.assertEqual(self.utimensat((1 << 64) - 100, path, self.map_times(timespec), 0), 0)
        atime = c.c_uint64.from_address(slot).value
        atime_nsec = c.c_uint64.from_address(slot + 8).value
        mtime = c.c_uint64.from_address(slot + 16).value
        mtime_nsec = c.c_uint64.from_address(slot + 24).value
        self.assertGreaterEqual(atime, 100)
        self.assertGreaterEqual(mtime, 100)
        self.assertLess(atime_nsec, 1_000_000_000)
        self.assertLess(mtime_nsec, 1_000_000_000)

    def test_invalid_nsec_and_flags_are_rejected_before_mutation(self):
        (path,) = self.paths(b"child\0")
        slot = self.timestamp_slot()
        before = bytes(c.string_at(slot, 48))
        invalid_nsec = (c.c_uint64 * 4)(1, 1_000_000_000, 2, 0)
        self.assertEqual(self.utimensat((1 << 64) - 100, path, self.map_times(invalid_nsec), 0), -22)
        self.assertEqual(self.utimensat((1 << 64) - 100, 0, 0, 4), -22)
        self.assertEqual(bytes(c.string_at(slot, 48)), before)

    def test_both_omit_is_a_noop_before_path_lookup_and_permissions(self):
        both_omit = (c.c_uint64 * 4)(0, 0x3ffffffe, 0, 0x3ffffffe)
        self.fsids[0] = 9999
        self.assertEqual(self.utimensat((1 << 64) - 100, 0, self.map_times(both_omit), 0), 0)
        self.assertEqual(self.utimensat((1 << 64) - 100, 0, 0, 4), -22)

    def test_futimesat_null_path_uses_fd_and_non_ext4_null_times_is_noop(self):
        self.assertEqual(self.futimesat(1, 0, 0), 0)
        timeval = (c.c_int64 * 4)(1, 2, 3, 4)
        self.assertEqual(self.futimesat(1, 0, self.map_times(timeval)), -95)
        self.assertEqual(self.futimesat(9, 0, 0), -9)

    def test_futimesat_updates_an_ext4_open_file_description(self):
        self.open_ext4_file()
        timeval = (c.c_int64 * 4)(21, 22, 23, 24)
        self.assertEqual(self.futimesat(3, 0, self.map_times(timeval)), 0)
        slot = self.timestamp_slot()
        self.assertEqual(c.c_uint64.from_address(slot).value, 21)
        self.assertEqual(c.c_uint64.from_address(slot + 8).value, 22000)
        self.assertEqual(c.c_uint64.from_address(slot + 16).value, 23)
        self.assertEqual(c.c_uint64.from_address(slot + 24).value, 24000)

    def test_non_owner_may_only_set_both_times_to_now_and_needs_write_access(self):
        (path,) = self.paths(b"child\0")
        self.fsids[0] = 1234
        c.c_uint32.from_address(self.row + 4).value = 0o100666
        explicit = (c.c_uint64 * 4)(1, 2, 3, 4)
        self.assertEqual(self.utimensat((1 << 64) - 100, path, self.map_times(explicit), 0), -1)
        now = (c.c_uint64 * 4)(0, 0x3fffffff, 0, 0x3fffffff)
        self.assertEqual(self.utimensat((1 << 64) - 100, path, self.map_times(now), 0), 0)


    def test_flags_and_partial_user_records_fail_without_a_timestamp_write(self):
        (path,) = self.paths(b"child\0")
        record = (c.c_uint64 * 4)(1, 2, 3, 4)
        pointer = c.addressof(record)
        self.map_segments((path, 6, 4), (pointer, 31, 4))
        before = self.snapshot()
        self.assertEqual(self.utimensat(-100, path, pointer, 4), -22)
        self.assertEqual(self.utimensat(-100, path, pointer, 0), -14)
        self.assertEqual(self.utime(0, 0), -14)
        self.assertEqual(self.utimes(0, 0), -14)
        self.assertEqual(self.snapshot(), before)

    def test_empty_path_and_missing_clock_preserve_previous_state_on_failure(self):
        (empty,) = self.paths(b"\0")
        self.cwd.value = self.row
        self.hz.value = 0
        before = self.snapshot()
        self.assertEqual(self.utimensat(-100, empty, 0, 0x1000), -22)
        self.assertEqual(self.snapshot(), before)
        self.hz.value = 1 << 40
        self.assertEqual(self.utimensat(-100, empty, 0, 0x1000), 0)
        a, b, m, n, changed, frac = struct.unpack("<6Q", c.string_at(self.timestamp_slot(), 48))
        self.assertGreaterEqual(a, 100)
        self.assertEqual((a, b), (m, n))
        self.assertEqual((a, b), (changed, frac))
        self.assertEqual(self.state.value, 1)

    def test_non_owner_write_denial_and_fowner_override(self):
        self.open_ext4_file()
        self.fsids[0] = 1234
        c.c_uint32.from_address(self.row + 4).value = 0o100444
        self.assertEqual(self.futimesat(3, 0, 0), -13)
        self.caps.value = 1 << 3
        timeval = (c.c_int64 * 4)(-2, 999999, 10, 0)
        self.assertEqual(self.futimesat(3, 0, self.map_times(timeval)), 0)
        self.assertEqual(c.c_int64.from_address(self.timestamp_slot()).value, -2)


class SnapshotRemovalTests(SnapshotMutationFixture):
    @classmethod
    def setUpClass(cls):
        super().setUpClass()
        cls.find_name = cls.lib.ext4_snapshot_rename_find
        cls.rmdir = cls.lib.ext4_snapshot_rmdir
        cls.unlink = cls.lib.ext4_snapshot_unlink
        for entry in (cls.find_name, cls.rmdir, cls.unlink):
            entry.argtypes = [c.c_void_p]
            entry.restype = c.c_int64
        cls.unlink.argtypes = [c.c_void_p, c.c_void_p, c.c_uint32]

    def test_unlink_alias_keeps_the_other_record_and_pinned_data(self):
        self.entries((11, b"child", 1), (11, b"second", 1))
        self.links.value = self.refs.value = 2
        self.data.value = self.base + 1024
        self.used.value = 2048
        c.memmove(self.data.value, b"hello", 5)
        self.basename(b"second")
        self.assertEqual(self.find_name(self.root), self.base + 40)
        before = bytes(self.arena[:1024])
        self.assertEqual(self.unlink(self.root, self.row, 0), 0)
        self.assertEqual(self.find_name(self.root), 0)
        self.assertEqual(bytes(self.arena[:40]), before[:40])
        self.assertEqual(bytes(self.arena[40:48]), bytes(4) + before[44:46] + bytes(2))
        self.assertEqual(bytes(self.arena[48:1024]), before[48:])
        self.assertEqual((self.links.value, self.refs.value, self.cookie.value), (1, 1, 25))
        self.basename(b"child")
        self.assertEqual(self.unlink(self.root, self.row, 0), 0)
        self.assertEqual((self.links.value, self.refs.value, self.cookie.value), (0, 0, 0))
        self.assertEqual(c.string_at(self.data.value, 5), b"hello")
        self.assertEqual(self.state.value, 2)
        self.assertEqual(bytes(self.dirty[:3]), bytes((DATA | METADATA, METADATA, 0)))
        parent = TIMES.unpack_from(self.ns, self.times)
        target = TIMES.unpack_from(self.ns, self.times + TIMES.size)
        self.assertEqual(parent[:2] + target[:4], (0,) * 6)
        self.assertGreaterEqual(parent[2], 100)
        self.assertEqual(parent[2:4], parent[4:])
        self.assertGreaterEqual(target[4], 100)
        self.assert_root_pairs(0)

    def test_denial_wrong_type_wrong_inode_and_invalid_rows_are_read_only(self):
        self.fsids[0] = 123
        before = self.snapshot()
        self.assertEqual(self.unlink(self.root, self.row, 0), -13)
        self.assertEqual(self.unlink(self.root, self.row, 2), -20)
        self.assertEqual(self.unlink(self.root, self.root, 0), -21)
        self.assertEqual(self.unlink(self.root, self.row + 1, 0), -5)
        self.assertEqual(self.rmdir(self.root), -20)
        self.assertEqual(self.find_name(self.row), -20)
        self.assertEqual(before, self.snapshot())
        c.c_uint32.from_address(self.root + 4).value = 0o041777
        self.assertEqual(self.unlink(self.root, self.row, 0), -1)
        self.fsids[0] = 0
        self.entries((12, b"child", 1))
        before = self.snapshot()
        self.assertEqual(self.unlink(self.root, self.row, 0), -2)
        self.assertEqual(before, self.snapshot())

    def test_late_corruption_and_released_backing_cannot_mutate_a_prefix(self):
        self.entries((11, b"child", 1), (12, b"bad", 1))
        c.c_uint16.from_address(self.base + 44).value = 0
        before = self.snapshot()
        self.assertEqual(self.find_name(self.root), -5)
        self.assertEqual(self.unlink(self.root, self.row, 0), -5)
        self.assertEqual(before, self.snapshot())
        self.entries((11, b"child", 1))
        self.free[0] = 1
        self.assertEqual(self.find_name(self.root), -5)
        self.free[0] = 0
        self.root_links.value = 0
        self.assertEqual(self.find_name(self.root), -2)

    def test_rmdir_preserves_detached_directory_and_does_not_remove_root_or_dots(self):
        self.child_directory(deferred=True)
        self.basename(b".")
        self.assertEqual(self.rmdir(self.root), -22)
        self.basename(b"..")
        self.assertEqual(self.rmdir(self.root), -39)
        self.basename(b"root")
        self.entries((2, b"root", 2))
        self.assertEqual(self.rmdir(self.root), -16)
        self.entries((11, b"child", 2))
        self.basename(b"missing")
        self.assertEqual(self.rmdir(self.root), -2)
        self.basename(b"child")
        self.assert_root_pairs(0)
        self.assertEqual(self.rmdir(self.root), 0)
        self.assert_root_pairs(1)
        self.assertEqual((self.links.value, self.refs.value, self.cookie.value), (0, 0, 0))
        self.assertEqual((self.root_links.value, self.parent.value), (2, self.root))
        self.assertEqual(c.string_at(self.data.value, 1024), self.blocks[0])
        self.assertEqual(self.state.value, 2)
        self.assertEqual(self.find_name(self.root), 0)
        self.assertEqual(self.find_name(self.row), -2)

    def test_rmdir_rejects_live_children_bad_records_and_failed_fills(self):
        self.child_directory((12, b"live", 1))
        before = self.snapshot()
        self.assertEqual(self.rmdir(self.root), -39)
        self.assertEqual(before, self.snapshot())
        c.c_uint16.from_address(self.data.value + 28).value = 0
        self.assertEqual(self.rmdir(self.root), -5)
        self.data.value = 0
        self.missing.add(0)
        self.assertEqual(self.rmdir(self.root), -5)
        self.assertEqual(self.data.value, 0)
        self.assertEqual(self.state.value, 0)
        self.assertEqual((self.root_links.value, self.links.value, self.refs.value), (3, 2, 1))
        self.assert_root_pairs(1)


class SnapshotPrivateLookupTests(SnapshotNamesFixture):
    @classmethod
    def setUpClass(cls):
        super().setUpClass()
        cls.find = cls.lib.ext4_user_find_row
        cls.find.argtypes = [c.c_void_p, c.c_uint32]
        cls.find.restype = c.c_uint64
        cls.lookup = cls.lib.ext4_user_private_lookup
        cls.lookup.argtypes = [c.c_void_p, c.c_void_p, c.c_char_p, c.c_uint32,
                               c.c_void_p, c.POINTER(c.c_uint64)]
        cls.lookup.restype = c.c_uint32

    def resolve(self, name):
        scratch, result = c.create_string_buffer(8192), c.c_uint64()
        status = self.lookup(self.ns, self.root, name, 0, scratch, c.byref(result))
        return status, result.value

    def test_cached_directories_require_their_parent_but_files_can_alias(self):
        self.sparse.value = 1
        self.assertEqual(self.find(self.root, 2), self.root)
        self.assertEqual(self.find(self.row, 2), 0)
        self.assertEqual(self.find(self.row, 11), self.row)
        self.assertEqual(self.reads, [])
        self.assert_root_pairs(0)

    def test_eager_miss_distinguishes_a_missing_name_from_a_missing_row(self):
        self.assertEqual(self.resolve(b"child"), (0, self.row))
        self.evict()
        self.assertEqual(self.find(self.root, 11), 0)
        self.assertEqual(self.resolve(b"child")[0], 5)
        self.assertEqual(self.resolve(b"other")[0], 2)
        self.assertEqual(self.reads, [])
        self.assert_root_pairs(0)

    def test_sparse_lookup_restores_on_discovery_miss_and_io_error(self):
        self.sparse.value = 1
        self.state.value = 1
        self.evict()
        self.assertEqual(self.resolve(b"child"), (0, self.row))
        self.assertEqual(self.count.value, 2)
        self.assertEqual(self.reads, [("inode", 11, 1)])
        self.assertEqual(self.find(self.root, 11), self.row)
        self.assert_root_pairs(1)
        self.assertEqual(self.resolve(b"other")[0], 2)
        self.entries((12, b"lost", 1))
        self.assertEqual(self.resolve(b"lost")[0], 5)
        self.assertEqual(self.count.value, 2)
        self.assertEqual(self.reads[-1], ("inode", 12, 5))
        self.assert_root_pairs(3)

    def test_directory_discovery_checks_dot_entries_under_one_root_switch(self):
        self.sparse.value = 1
        self.evict()
        self.entries((11, b"child", 2))
        self.disk_inode = c.create_string_buffer(inode(0o040755, 1024))
        self.blocks[0] = directory(11, 12, size=1024)
        self.assertEqual(self.find(self.root, 11), 0)
        self.assertEqual(self.count.value, 1)
        self.blocks[0] = directory(11, 2, size=1024)
        self.assertEqual(self.find(self.root, 11), self.row)
        self.assertEqual(self.parent.value, self.root)
        self.assertEqual({e[2] for e in self.reads}, {1, 3})
        self.assert_root_pairs(2)

    def test_private_basename_does_not_follow_a_discovered_symlink(self):
        self.sparse.value = 1
        self.evict()
        self.entries((11, b"alias", 7))
        self.disk_inode = c.create_string_buffer(
            inode(0o120777, 4, link=b"gone", blocks=0, flags=0))
        self.assertEqual(self.resolve(b"alias"), (0, self.row))
        self.assertEqual(c.c_uint32.from_address(self.row + 56).value, 7)
        self.assertEqual(self.data.value, 0)
        self.assert_root_pairs(1)


class SnapshotDirectoryStreamTests(SnapshotIOFixture):
    @classmethod
    def setUpClass(cls):
        super().setUpClass()
        cls.validate = cls.lib.ext4_user_validate_directory
        cls.validate.argtypes = [c.c_uint64, c.c_void_p]
        cls.validate.restype = c.c_uint32
        cls.get_record = cls.lib.ext4_host_record_probe
        cls.get_record.argtypes = [c.c_void_p, c.c_uint64]
        cls.get_record.restype = c.c_void_p
        cls.canonical = cls.lib.ext4_user_canonical_entry
        cls.target = cls.lib.ext4_user_symlink_target
        for entry in (cls.canonical, cls.target):
            entry.argtypes = [c.c_void_p]
            entry.restype = c.c_void_p

    def setUp(self):
        super().setUp()
        self.install_roots()
        self.failed = self.record(c.c_uint8, "ext4_writeback_failed")
        self.record(c.c_uint32, "ext4_block_size").value = 1024
        self.record(c.c_uint32, "ext4_inode_count").value = 128
        self.record(c.c_uint32, "ext4_dirent_has_filetype").value = 1
        self.original(2048, kind=2)
        self.blocks[0] = directory(11, 11, (12, b"one", 1), size=1024)
        self.blocks[1] = directory(11, 11, (13, b"two", 1), size=1024)
        self.child = self.row - ROW.size
        ROW.pack_into(self.ns, HEADER.size, 12, 0o100644, 0, 0, 1, 0,
                      0, 0, self.row, 25, 1, 1)

    def name(self, pointer):
        self.assertIsNotNone(pointer)
        return c.string_at(pointer + 8, c.c_uint8.from_address(pointer + 6).value)

    def test_validated_walk_caches_one_block_and_reloads_after_lookahead(self):
        self.state.value = 1  # An unbacked directory must still stream.
        self.assertEqual(self.validate(24, self.row), 0)
        self.assert_root_pairs(1)
        self.assertEqual(self.name(self.get_record(self.row, 0)), b".")
        self.assertEqual(self.name(self.get_record(self.row, 24)), b"one")
        self.assert_root_pairs(2)
        self.assertEqual(self.name(self.get_record(self.row, 1048)), b"two")
        self.assertEqual(self.name(self.get_record(self.row, 24)), b"one")
        self.assert_root_pairs(4)
        self.assertEqual([n for op, n, _ in self.reads if op == "block"], [0, 1, 0, 1, 0])
        for cookie in (1, 1020, 2048, (1 << 64) - 1):
            self.assertIsNone(self.get_record(self.row, cookie))
        self.assertIsNone(self.get_record(self.child, 0))
        self.assert_root_pairs(4)

    def test_invalid_cookie_late_corruption_and_failed_refill_retire_stale_tags(self):
        self.assertEqual(self.validate(2048, self.row), 0)
        self.assertEqual(self.name(self.get_record(self.row, 24)), b"one")
        self.missing.add(1)
        self.assertIsNone(self.get_record(self.row, 1048))
        self.assertEqual(self.name(self.get_record(self.row, 24)), b"one")
        self.assert_root_pairs(4)
        self.assertEqual(self.validate(4, self.row), 1)
        self.assertIsNone(self.get_record(self.row, 24))
        self.missing.clear()
        self.assertEqual(self.validate(4, self.row), 2)
        self.assertIsNone(self.get_record(self.row, 24))
        self.assert_root_pairs(6)

    def test_getcwd_invalidates_the_directory_page_before_borrowing_it(self):
        self.assertEqual(self.validate(0, self.row), 0)
        self.assertEqual(self.name(self.get_record(self.row, 1048)), b"two")
        self.assertEqual(self.name(self.canonical(self.child)), b"one")
        self.assertEqual(self.name(self.get_record(self.row, 1048)), b"two")
        self.assert_root_pairs(4)
        c.c_uint64.from_address(self.child + 40).value = self.row + 1
        self.assertIsNone(self.canonical(self.child))
        self.assert_root_pairs(4)

    def test_directories_in_memory_are_read_from_there(self):
        self.data.value = self.base
        ram = directory(11, 11, (12, b"ram", 1), size=1024) + self.blocks[1]
        c.memmove(self.base, ram, len(ram))
        for state, failed in ((0, 0), (1, 0), (2, 0), (0, 1)):
            self.state.value, self.failed.value = state, failed
            self.assertEqual(self.validate(24, self.row), 0)
            self.assertEqual(self.get_record(self.row, 24), self.base + 24)
            self.assertEqual(self.name(self.canonical(self.child)), b"ram")
        self.assert_root_pairs(0)
        self.assertEqual(self.reads, [])
        self.data.value = 0
        self.assertEqual(self.validate(24, self.row), 0)
        self.assertEqual(self.name(self.get_record(self.row, 24)), b"one")
        self.assert_root_pairs(2)

    def test_readlink_reads_original_inline_target_and_honors_ram_override(self):
        self.original(6, kind=7)
        self.disk_inode = c.create_string_buffer(inode(0o120777, 6, link=b"target", blocks=0))
        pointer = self.target(self.row)
        self.assertIsNotNone(pointer)
        self.assertEqual(c.string_at(pointer, 6), b"target")
        self.assert_root_pairs(1)
        self.disk_inode = c.create_string_buffer(inode(0o120777, 6, link=b"bad\0xx", blocks=0))
        self.assertIsNone(self.target(self.row))
        self.assert_root_pairs(2)
        self.data.value = self.base
        self.assertEqual(self.target(self.row), self.base)
        self.assert_root_pairs(2)


class SnapshotEntrySyscallTests(SnapshotPathFixture):
    """Calls that add, remove or move names, and those that write them back."""
    FSYNC, FDATASYNC, SYNC, SYNCFS = 74, 75, 162, 306
    RENAME, MKDIR, RMDIR, LINK, UNLINK, SYMLINK = 82, 83, 84, 86, 87, 88
    MKDIRAT, UNLINKAT, RENAMEAT, LINKAT, SYMLINKAT, RENAMEAT2 = 258, 263, 264, 265, 266, 316
    AT_FDCWD, EMPTY = -100, 0x1000

    def setUp(self):
        super().setUp()
        self.record(c.c_uint32, "kernel_user_umask_xor")
        self.fds[4] = 0x87  # A directory descriptor for the root.
        struct.pack_into("<QIIQQ", self.files, 3 * 32, self.root, 1, 1, 0, 24)

    def open_child(self):
        self.fds[3] = 0x8c
        struct.pack_into("<QIIQQ", self.files, 4 * 32, 0, 1, 1, 0, self.row)

    def node(self, index):
        return ROW.unpack_from(self.ns, HEADER.size + index * ROW.size)

    def add_row(self, index, number, mode, kind, *, nlink=1, data=0, size=0, cookie=0):
        ROW.pack_into(self.ns, HEADER.size + index * ROW.size, number, mode, 0, 0, nlink,
                      size, 2, data, self.root, cookie, kind, 1)
        self.count.value = max(self.count.value, index + 1)

    def names(self, index):
        """Live (name, inode, type) entries of a directory row, without its dots."""
        fields = self.node(index)
        block, found, offset = c.string_at(fields[7], fields[5]), [], 0
        while offset < len(block):
            number, length, size, kind = struct.unpack_from("<IHBB", block, offset)
            if number:
                found.append((block[offset + 8:offset + 8 + size], number, kind))
            offset += length
        self.assertEqual([entry[0] for entry in found[:2]], [b".", b".."])
        return found[2:]

    def reject(self, *rows):
        """Failed calls leave every name, row, block and flag alone."""
        before = self.snapshot()
        for error, *args in rows:
            with self.subTest(args=args):
                self.assertEqual(self.syscall(*args), error)
                self.assertEqual(self.snapshot(), before)

    def test_mkdir_writes_the_record_row_and_dot_entries(self):
        self.fsids[1] = 7
        new, = self.paths(b"new//")
        self.assertEqual(self.syscall(self.MKDIR, new, 0o1777), 0)
        self.assertEqual(self.node(2), (12, 0o040755, 0, 7, 2, 1024, 2, self.base + 1024,
                                        self.root, 41, 2, 1))
        self.assertEqual((self.count.value, self.used.value, self.saved[2]), (3, 2048, 1024))
        self.assertEqual((self.root_links.value, self.state.value), (3, 1))
        self.assertEqual(bytes(self.arena[:1024]),
                         directory(2, 2, (11, b"child", 1), (12, b"new", 2), size=1024))
        self.assertEqual(bytes(self.arena[1024:2048]), directory(12, 2, size=1024))
        stamps = TIMES.unpack_from(self.ns, self.times + 2 * TIMES.size)
        self.assertGreaterEqual(stamps[0], 100)
        self.assertEqual(stamps[:2], stamps[2:4])
        self.assertEqual(stamps[:2], stamps[4:])

    def test_mkdir_errors_and_group_inheritance(self):
        child, dot, root, missing, below, new = self.paths(
            b"child", b".", b"/", b"missing/x", b"child/x", b"new")
        self.reject((-17, self.MKDIR, child, 0), (-17, self.MKDIR, dot, 0),
                    (-17, self.MKDIR, root, 0), (-2, self.MKDIR, missing, 0),
                    (-20, self.MKDIR, below, 0), (-14, self.MKDIR, 0, 0),
                    (-9, self.MKDIRAT, 9, new, 0))
        self.fsids[0] = 1
        self.reject((-13, self.MKDIR, new, 0o700))
        self.fsids[0] = 0
        self.sparse.value = 1  # No inode on disk can be proven free.
        self.reject((-28, self.MKDIR, new, 0o700))
        self.sparse.value = 0
        struct.pack_into("<III", self.ns, HEADER.size + 4, 0o042755, 0, 42)
        self.assertEqual(self.syscall(self.MKDIRAT, 4, new, 0o777), 0)
        self.assertEqual(self.node(2)[1:4], (0o042755, 0, 42))

    def test_growing_the_parent_accounts_for_the_new_directory(self):
        fill = [(11, letter * size, 1) for letter, size in
                ((b"x", 255), (b"y", 255), (b"z", 255), (b"w", 170))]
        self.entries((11, b"child", 1), *fill)
        new, = self.paths(b"newdir")
        capacity = c.c_uint32.from_buffer(self.ns, 8)
        capacity.value = 2048
        self.reject((-28, self.MKDIR, new, 0o755))
        capacity.value = 3072
        self.assertEqual(self.syscall(self.MKDIR, new, 0o755), 0)
        root, child = self.node(0), self.node(2)
        # The parent grows where it is, and the child goes behind it.
        self.assertEqual((root[5], root[7]), (2048, self.base))
        self.assertEqual((child[7], child[9]), (self.base + 2048, 1025))
        self.assertEqual((self.used.value, self.free[0]), (3072, 0))
        self.assertEqual(self.names(0), [(b"child", 11, 1)]
                         + [(name, 11, 1) for _, name, _ in fill] + [(b"newdir", 12, 2)])

    def test_symlink_keeps_its_target_opaque_and_ignores_umask(self):
        c.c_uint32.in_dll(self.lib, "kernel_user_umask_xor").value = 0o077 ^ 0o022
        target, name, second, slash, child, empty = self.paths(
            b"../no/such//file", b"link", b"second", b"other/", b"child", b"")
        self.assertEqual(self.syscall(self.SYMLINK, target, name), 0)
        self.assertEqual(self.node(2), (12, 0o120777, 0, 0, 1, 16, 2, self.base + 1024,
                                        self.root, 41, 7, 1))
        self.assertEqual(c.string_at(self.base + 1024, 17), b"../no/such//file\0")
        self.assertEqual(self.syscall(self.SYMLINKAT, target, 4, second), 0)
        self.assertEqual(self.names(0), [(b"child", 11, 1), (b"link", 12, 7), (b"second", 13, 7)])
        self.reject((-17, self.SYMLINK, target, name), (-17, self.SYMLINK, target, child),
                    (-2, self.SYMLINK, target, slash), (-2, self.SYMLINK, empty, name),
                    (-2, self.SYMLINK, target, empty), (-14, self.SYMLINK, 0, name),
                    (-9, self.SYMLINKAT, target, 9, name))
        long = c.create_string_buffer(b"x" * 4096)
        self.map_segments((c.addressof(long), 4097, 4))
        self.reject((-36, self.SYMLINK, c.addressof(long), 0))
        self.map_segments((c.addressof(long), 4095, 4))
        self.reject((-14, self.SYMLINK, c.addressof(long), 0))

    def test_creation_reuses_a_detached_row_only_after_its_last_close(self):
        child, again, other = self.paths(b"child", b"again", b"other")
        self.data.value, self.used.value = self.base + 1024, 2048
        c.memset(self.base + 1024, 0xA5, 1024)
        self.open_child()
        self.assertEqual(self.syscall(self.UNLINK, child), 0)
        self.assertEqual(self.syscall(self.MKDIR, again, 0o755), 0)
        self.assertEqual((self.count.value, self.node(2)[0]), (3, 12))
        self.fds[3] = 0
        c.c_uint32.from_buffer(self.files, 4 * 32 + 12).value = 0
        self.assertEqual(self.syscall(self.MKDIR, other, 0o700), 0)
        self.assertEqual((self.count.value, self.used.value, self.saved[1]), (3, 3072, 1024))
        self.assertEqual(self.node(1)[:8], (11, 0o040700, 0, 0, 2, 1024, 2, self.base + 1024))
        self.assertEqual(bytes(self.arena[1024:2048]), directory(11, 2, size=1024))

    def test_reuse_releases_a_reservation_that_is_too_small(self):
        child, target, name = self.paths(b"child", b"t" * 1500, b"link")
        self.data.value, self.used.value = self.base + 1024, 2048
        self.assertEqual(self.syscall(self.UNLINK, child), 0)
        self.assertEqual(self.syscall(self.SYMLINK, target, name), 0)
        self.assertEqual(self.node(1)[4:8], (1, 1500, 4, self.base + 2048))
        self.assertEqual((self.saved[1], self.used.value, list(self.free[:4])),
                         (2048, 4096, [0, 1, 0, 0]))
        self.assertEqual(c.string_at(self.base + 2048, 2048), b"t" * 1500 + bytes(548))

    def test_open_creates_an_empty_file(self):
        name, = self.paths(b"made")
        self.assertEqual(self.syscall(2, name, 0xC1, 0o666), 3)
        self.assertEqual(self.node(2), (12, 0o100644, 0, 0, 1, 0, 0, self.base, self.root, 41, 1, 1))
        self.assertEqual(struct.unpack_from("<Q", self.files, 4 * 32 + 24)[0], self.root + 2 * ROW.size)
        self.assertEqual((self.used.value, self.names(0)), (1024, [(b"child", 11, 1), (b"made", 12, 1)]))
        self.reject((-17, 2, name, 0xC1, 0o666))

    def test_link_adds_a_name_without_moving_the_canonical_one(self):
        child, alias, slash, dot, missing = self.paths(b"child", b"alias", b"new/", b".", b"no")
        self.reject((-17, self.LINK, child, child), (-1, self.LINK, dot, alias),
                    (-2, self.LINK, missing, alias), (-2, self.LINK, child, slash),
                    (-22, self.LINKAT, 4, child, 4, alias, 1))
        self.assertEqual(self.syscall(self.LINK, child, alias), 0)
        self.assertEqual((self.links.value, self.refs.value, self.cookie.value), (2, 2, 25))
        self.assertEqual(bytes(self.arena[:1024]),
                         directory(2, 2, (11, b"child", 1), (11, b"alias", 1), size=1024))
        stamps = TIMES.unpack_from(self.ns, self.times + TIMES.size)
        self.assertEqual(stamps[:4], (0, 0, 0, 0))
        self.assertGreaterEqual(stamps[4], 100)
        self.links.value = 65000
        self.reject((-31, self.LINK, child, missing))
        self.links.value = 0
        self.reject((-2, self.LINK, child, missing))

    def test_link_from_a_descriptor_needs_a_capability(self):
        self.open_child()
        empty, alias = self.paths(b"", b"alias")
        self.reject((-2, self.LINKAT, 3, empty, 4, alias, self.EMPTY),
                    (-14, self.LINKAT, 3, 0, 4, alias, self.EMPTY))
        self.caps.value = 1 << 2
        self.reject(*((error, self.LINKAT, fd, empty, 4, alias, self.EMPTY) for error, fd in
                      ((-1, 4), (-1, self.AT_FDCWD), (-18, 1), (-9, 9))))
        self.assertEqual(self.syscall(self.LINKAT, 3, empty, 4, alias, self.EMPTY), 0)
        self.assertEqual(self.names(0), [(b"child", 11, 1), (b"alias", 11, 1)])

    def test_unlink_and_rmdir_check_the_type_and_flags(self):
        child, root, dot = self.paths(b"child", b"/", b".")
        self.reject((-20, self.RMDIR, child), (-16, self.RMDIR, root), (-22, self.RMDIR, dot),
                    (-21, self.UNLINK, dot), (-22, self.UNLINKAT, 4, child, 1),
                    (-20, self.UNLINKAT, 4, child, 0x200))
        self.assertEqual(self.syscall(self.UNLINKAT, 4, child, 0), 0)
        self.assertEqual((self.names(0), self.links.value), ([], 0))
        self.reject((-2, self.UNLINK, child))
        self.child_directory()
        slash, = self.paths(b"child/")
        self.assertEqual(self.syscall(self.RMDIR, slash), 0)
        self.assertEqual((self.names(0), self.root_links.value), ([], 2))

    def test_rename_in_place_replacement_and_aliases(self):
        self.entries((11, b"child", 1), (12, b"second", 1))
        self.add_row(2, 12, 0o100644, 1, cookie=41)
        child, second, moved = self.paths(b"child", b"second", b"a-longer-name")
        self.reject((-17, self.RENAMEAT2, 4, child, 4, second, 1))
        self.assertEqual(self.syscall(self.RENAME, child, second), 0)
        self.assertEqual(self.names(0), [(b"second", 11, 1)])
        self.assertEqual((self.node(2)[4], self.node(2)[9], self.node(2)[11]), (0, 0, 0))
        self.assertEqual((self.links.value, self.cookie.value), (1, 41))
        self.assertGreaterEqual(TIMES.unpack_from(self.ns, self.times + 2 * TIMES.size)[4], 100)
        self.assertEqual(self.syscall(self.RENAMEAT, 4, second, self.AT_FDCWD, moved), 0)
        self.assertEqual((self.names(0), self.cookie.value), ([(b"a-longer-name", 11, 1)], 41))
        # Two links to one inode: success, and both names stay.
        self.entries((11, b"child", 1), (11, b"second", 1))
        self.reject((0, self.RENAME, child, second), (-17, self.RENAMEAT2, 4, child, 4, second, 1))

    def test_rename_moves_a_name_that_no_longer_fits_its_record(self):
        self.entries((11, b"child", 1), (11, b"second", 1))
        self.links.value = self.refs.value = 2
        child, second, moved = self.paths(b"child", b"second", b"a-longer-name")
        self.assertEqual(self.syscall(self.RENAME, child, moved), 0)
        self.assertEqual(self.names(0), [(b"second", 11, 1), (b"a-longer-name", 11, 1)])
        self.assertEqual((self.cookie.value, self.links.value), (57, 2))
        # The other link moves without taking the canonical record with it.
        self.assertEqual(self.syscall(self.RENAME, second, child), 0)
        self.assertEqual(self.names(0), [(b"child", 11, 1), (b"a-longer-name", 11, 1)])
        self.assertEqual(self.cookie.value, 57)

    def test_rename_errors_do_not_publish(self):
        child, dot, root, slash, missing, new = self.paths(
            b"child", b".", b"/", b"child/", b"missing", b"new")
        at = (self.RENAMEAT2, 4, child, 4, new)
        self.reject((-22, *at, 3), (-22, *at, 8), (-95, *at, 2), (-95, *at, 4), (-95, *at, 5),
                    (-16, self.RENAME, dot, new), (-16, self.RENAME, root, new),
                    (-16, self.RENAME, child, dot), (-2, self.RENAME, missing, new),
                    (-20, self.RENAME, slash, new), (-14, self.RENAME, child, 0))
        self.fsids[0] = 5
        self.reject((-13, self.RENAME, child, new))
        c.c_uint32.from_address(self.root + 4).value = 0o041777
        self.reject((-1, self.RENAME, child, new))

    def test_rename_directories_between_parents(self):
        self.entries((11, b"a", 2), (12, b"b", 2), (13, b"file", 1))
        for index, number, cookie in ((1, 11, 25), (2, 12, 37)):
            data = self.base + 1024 * index
            c.memmove(data, directory(number, 2, size=1024), 1024)
            self.add_row(index, number, 0o040755, 2, nlink=2, data=data, size=1024, cookie=cookie)
        self.add_row(3, 13, 0o100644, 1, cookie=49)
        self.used.value, self.root_links.value = 3072, 4
        a, b, bare, inner, below, file, last = self.paths(
            b"a", b"b/", b"b", b"b/a/", b"b/a/x", b"file", b"c")
        self.reject((-20, self.RENAME, a, file), (-21, self.RENAME, file, bare))

        root_mode, b_mode = (c.c_uint32.from_address(self.root + index * ROW.size + 4)
                             for index in (0, 2))
        root_mode.value = b_mode.value = 0o040777
        self.fsids[0] = 5  # Moving a directory rewrites its "..".
        self.reject((-13, self.RENAME, a, inner))
        self.fsids[0] = 0

        b_row = self.root + 2 * ROW.size
        self.assertEqual(self.syscall(self.RENAME, a, inner), 0)
        self.assertEqual((self.root_links.value, self.node(2)[4]), (3, 3))
        self.assertEqual((self.node(1)[8], self.node(1)[9]), (b_row, 25))
        self.assertEqual(c.string_at(self.base + 1024, 1024), directory(11, 12, size=1024))
        self.assertEqual((self.names(0), self.names(2)),
                         ([(b"b", 12, 2), (b"file", 13, 1)], [(b"a", 11, 2)]))
        self.reject((-22, self.RENAME, b, below), (-39, self.RENAME, inner, b),
                    (0, self.RENAME, inner, inner))

        self.assertEqual(self.syscall(self.RENAME, inner, last), 0)
        self.assertEqual((self.root_links.value, self.node(2)[4]), (4, 2))
        self.assertEqual(self.syscall(self.RENAME, last, b), 0)  # Replace an empty directory.
        self.assertEqual((self.root_links.value, self.node(2)[4], self.node(2)[11]), (3, 0, 0))
        self.assertEqual(self.names(0), [(b"b", 11, 2), (b"file", 13, 1)])
        self.assertEqual(self.node(1)[8], self.root)
        self.assertEqual(c.string_at(self.base + 1024, 1024), directory(11, 2, size=1024))

    def test_sync_switches_roots_only_for_eligible_data(self):
        self.open_child()
        # Without a device, a save fails after the root switch.
        self.lib.ext4_host_prepare_writer.argtypes = [c.c_bool]
        self.lib.ext4_host_prepare_writer(True)
        self.addCleanup(self.lib.ext4_host_prepare_writer, False)
        self.record(c.c_uint64, "ext4_host_disk")
        seen = self.record(c.c_uint32 * 2, "ext4_host_disk_switches")
        for state, failed, status in ((0, 0, 0), (1, 0, -95), (2, 1, -5)):
            self.state.value, self.failed.value = state, failed
            self.assertEqual(self.syscall(self.SYNC), status)
        self.assertEqual(list(seen), [0, 0])
        self.assert_root_pairs(0)
        for pairs, args in enumerate(((self.SYNC,), (self.FSYNC, 3), (self.FDATASYNC, 4),
                                      (self.SYNCFS, 1)), 1):
            self.failed.value = 0
            self.assertEqual(self.syscall(*args), -5)
            self.assertEqual((self.failed.value, self.state.value), (1, 2))
            self.assertEqual(list(seen), [pairs, 2 * pairs - 1])
            self.assert_root_pairs(pairs)
        for error, *args in ((-22, self.FSYNC, 1), (-9, self.FDATASYNC, 9), (-9, self.SYNCFS, 9)):
            self.assertEqual(self.syscall(*args), error)
        self.assertEqual(seen[0], 4)


class SnapshotAttributeSyscallTests(SnapshotPathFixture):
    CHMOD, FCHMOD, CHOWN, FCHOWN, LCHOWN = 90, 91, 92, 93, 94
    FCHOWNAT, FCHMODAT, FCHMODAT2 = 260, 268, 452
    AT_FDCWD, EMPTY, NOFOLLOW = -100, 0x1000, 0x100

    def setUp(self):
        super().setUp()
        self.fds[3], self.fds[4] = 0x8c, 0x87
        struct.pack_into("<QIIQQ", self.files, 4 * 32, 71, 1, 1, 0, self.row)
        struct.pack_into("<QIIQQ", self.files, 3 * 32, self.root, 1, 1, 0, 24)
        self.group_count = c.c_uint32.in_dll(self.lib, "kernel_user_group_count")
        self.groups = self.record(c.c_uint32 * 32, "kernel_user_groups")
        self.file_mode = c.c_uint32.from_address(self.row + 4)
        self.uid = c.c_uint32.from_address(self.row + 8)
        self.gid = c.c_uint32.from_address(self.row + 12)

    def test_chmod_masks_type_follows_alias_and_uses_supplementary_groups(self):
        self.entries((11, b"child", 1), (11, b"alias", 1))
        child, alias = self.paths(b"child", b"alias")
        self.gid.value = 42
        self.assertEqual(self.syscall(self.CHMOD, child, 0o042751), 0)
        self.assertEqual(self.file_mode.value, 0o100751)
        self.groups[31], self.group_count.value = 42, 32
        self.assertEqual(self.syscall(self.FCHMODAT, 4, alias, 0o2750, -1), 0)
        self.assertEqual(self.file_mode.value, 0o102750)
        self.group_count.value = 33
        before = self.snapshot()
        self.assertEqual(self.syscall(self.FCHMOD, 3, 0o2700), -5)
        self.assertEqual(self.snapshot(), before)
        self.fsids[0] = 1001
        self.caps.value = 1 << 4
        self.assertEqual(self.syscall(self.FCHMOD, 3, 0o2700), -1)
        self.caps.value |= 1 << 3
        self.assertEqual(self.syscall(self.FCHMOD, 3, 0o2700), 0)
        self.assertEqual(self.file_mode.value, 0o102700)

    def test_ownership_requires_owner_and_permitted_group_or_cap_chown(self):
        (child,) = self.paths(b"child")
        self.fsids[1] = 13
        self.groups[0], self.group_count.value = 19, 1
        before = self.snapshot()
        for uid, gid in ((1, 13), (0, 18)):
            self.assertEqual(self.syscall(self.CHOWN, child, uid, gid), -1)
            self.assertEqual(self.snapshot(), before)
        self.assertEqual(self.syscall(self.CHOWN, child, -1, 13), 0)
        self.assertEqual(self.gid.value, 13)
        self.assertEqual(self.syscall(self.FCHOWNAT, 4, child, 0, 19, 0), 0)
        self.assertEqual(self.gid.value, 19)
        self.fsids[0] = 5
        self.caps.value = 1 << 3
        self.assertEqual(self.syscall(self.FCHOWN, 3, 0, 19), -1)
        self.caps.value = 1
        self.assertEqual(self.syscall(self.FCHOWN, 3, 0xfedcba98, 0x76543210), 0)
        self.assertEqual((self.uid.value, self.gid.value), (0xfedcba98, 0x76543210))

    def test_explicit_owner_clears_executable_setid_and_preserves_dirty_bits(self):
        self.state.value, self.dirty[1] = 2, 1
        self.file_mode.value = 0o106755
        self.links.value = 0
        self.refs.value = 0
        empty, = self.paths(b"")
        before = self.snapshot()
        self.assertEqual(self.syscall(self.FCHOWN, 3, -1, -1), 0)
        self.assertEqual(self.snapshot(), before)
        self.assertEqual(self.syscall(self.FCHOWNAT, 3, empty, 0, -1, self.EMPTY), 0)
        self.assertEqual((self.file_mode.value, self.state.value, self.dirty[1]),
                         (0o100755, 2, DATA | METADATA))
        stamps = TIMES.unpack_from(self.ns, self.times + TIMES.size)
        self.assertEqual(stamps[:4], (0, 0, 0, 0))
        self.assertGreaterEqual(stamps[4], 100)
        self.assertEqual(struct.unpack_from("<Q", self.files, 4 * 32)[0], 71)
        self.file_mode.value = 0o106644
        self.assertEqual(self.syscall(self.FCHOWN, 3, 0, -1), 0)
        self.assertEqual((self.file_mode.value, self.state.value, self.dirty[1]),
                         (0o102644, 2, DATA | METADATA))

    def test_noop_and_changes_to_pinned_directory_cwd_and_file(self):
        self.state.value = 0
        empty, = self.paths(b"")
        before = self.snapshot()
        self.assertEqual(self.syscall(self.FCHMOD, 3, 0o644), 0)
        self.assertEqual(self.syscall(self.FCHOWN, 3, -1, 0), 0)
        self.assertEqual(self.snapshot(), before)
        self.assertEqual(self.syscall(self.FCHMODAT2, 3, empty, 0o640, self.EMPTY), 0)
        self.assertEqual((self.file_mode.value, self.dirty[1], self.state.value),
                         (0o100640, METADATA, 2))
        self.assertEqual(self.syscall(self.FCHMOD, 4, 0o3770), 0)
        self.assertEqual(self.dirty[0], METADATA)
        self.fsids[1] = 11
        self.assertEqual(self.syscall(self.FCHOWNAT, self.AT_FDCWD, empty,
                                      -1, 11, self.EMPTY), 0)
        self.assertEqual(struct.unpack_from("<III", self.ns, HEADER.size + 4),
                         (0o043770, 0, 11))
        self.assertEqual((self.dirty[0], self.state.value), (METADATA, 2))
        self.assertEqual(self.syscall(self.FCHMOD, 3, 0o4644), 0)
        self.assertEqual((self.dirty[1], self.state.value), (METADATA, 2))

    def test_link_itself_can_change_owner_but_rejects_chmod(self):
        self.entries((11, b"child", 1), (12, b"alias", 7))
        self.count.value = 3
        c.memmove(self.base + 1024, b"child", 5)
        ROW.pack_into(self.ns, HEADER.size + 2 * ROW.size,
                      12, 0o120777, 0, 0, 1, 5, 0, self.base + 1024, self.root, 41, 7, 1)
        alias, = self.paths(b"alias")
        self.caps.value = 1
        self.assertEqual(self.syscall(self.FCHMODAT2, 4, alias, 0o600, self.NOFOLLOW), -95)
        self.assertEqual(self.syscall(self.CHMOD, alias, 0o600), 0)
        self.assertEqual(self.file_mode.value, 0o100600)
        self.assertEqual(self.syscall(self.LCHOWN, alias, 5, 6), 0)
        self.assertEqual(self.syscall(self.FCHOWNAT, 4, alias, -1, 7, self.NOFOLLOW), 0)
        self.assertEqual(struct.unpack_from("<III", self.ns, HEADER.size + 2 * ROW.size + 4),
                         (0o120777, 5, 7))
        self.assertEqual((self.uid.value, self.gid.value), (0, 0))
        self.assertEqual(self.syscall(self.CHOWN, alias, 8, -1), 0)
        self.assertEqual((self.uid.value, self.gid.value), (8, 0))
        self.assertEqual((self.state.value, bytes(self.dirty[:4])), (1, bytes((0, METADATA, METADATA, 0))))

    def test_bad_flags_paths_fds_and_rows_do_not_publish(self):
        empty, missing = self.paths(b"", b"missing")
        before = self.snapshot()
        for args, error in (
            ((self.FCHMODAT2, 3, 0, 0, 2), -22),
            ((self.FCHOWNAT, 3, 0, 0, 0, 2), -22),
            ((self.FCHMODAT2, 3, 0, 0, self.EMPTY), -14),
            ((self.FCHOWNAT, 3, 1, -1, -1, self.EMPTY), -14),
            ((self.CHMOD, 0, 0), -14),
            ((self.CHOWN, missing, -1, -1), -2),
            ((self.FCHMODAT, 4, empty, 0), -2),
            ((self.FCHMOD, self.AT_FDCWD, 0), -9),
            ((self.FCHOWN, 200, -1, -1), -9),
        ):
            self.assertEqual(self.syscall(*args), error)
        # A device file keeps its owner and mode in memory.
        self.fds[5] = 0x81
        saved = self.caps.value
        self.assertEqual(self.syscall(self.FCHOWN, 5, 0, 5), -1)
        self.caps.value = 0b1001  # CAP_CHOWN and CAP_FOWNER
        for mode, group in ((0o600, 5), (0o620, 0)):
            self.assertEqual(self.syscall(self.FCHMOD, 5, mode), 0)
            self.assertEqual(self.syscall(self.FCHOWN, 5, 0, group), 0)
        self.caps.value = saved
        for state in (0x14, 0x24, 0xc4):
            self.fds[5] = state
            self.assertEqual(self.syscall(self.FCHMOD, 5, 0), -1)
            self.assertEqual(self.syscall(self.FCHOWN, 5, 0, -1), -1)
            self.assertEqual(self.syscall(self.FCHOWN, 5, -1, -1), 0)
        for node in (0, self.row + 1, self.row + ROW.size):
            struct.pack_into("<Q", self.files, 4 * 32 + 24, node)
            self.assertEqual(self.syscall(self.FCHMOD, 3, 0), -5)
            self.assertEqual(self.syscall(self.FCHOWN, 3, -1, -1), -5)
        struct.pack_into("<I", self.files, 4 * 32 + 12, 0)
        self.assertEqual(self.syscall(self.FCHOWN, 3, -1, -1), -9)
        self.assertEqual(self.snapshot(), before)


class SnapshotStatSyscallTests(SnapshotPathFixture):
    STAT, FSTAT, LSTAT, NEWFSTATAT, STATX = 4, 5, 6, 262, 332
    AT_FDCWD, AT_EMPTY_PATH, AT_SYMLINK_NOFOLLOW = -100, 0x1000, 0x100

    def setUp(self):
        super().setUp()
        self.output = (c.c_ubyte * 258)()
        self.dest = c.addressof(self.output) + 1
        self.request()
        self.fds[3], self.fds[4] = 0x8c, 0x87  # file slot 4, directory slot 3
        struct.pack_into("<QIIQQ", self.files, 4 * 32, 71, 1, 1, 0, self.row)
        struct.pack_into("<QIIQQ", self.files, 3 * 32, self.root, 1, 1, 0, 24)
        self.stamps = (-5, 901, 202, 87, 303, 65)
        TIMES.pack_into(self.ns, self.times + TIMES.size, *self.stamps)
        struct.pack_into("<IIIIIIQ", self.ns, HEADER.size + ROW.size,
                         11, 0o100640, 0xabcd1234, 0x98765432, 2, 0x80000001, 1 << 35)

    def request(self, name=b"", writable=256):
        self.path = c.create_string_buffer(name)
        self.map_segments((c.addressof(self.path), len(self.path), 4), (self.dest, writable, 2))
        c.memset(c.addressof(self.output), 0xa5, len(self.output))
        return c.addressof(self.path)

    def check_record(self, expected, *args):
        c.memset(c.addressof(self.output), 0xa5, len(self.output))
        self.assertEqual(self.syscall(*args), 0)
        self.assertEqual(bytes(self.output), b"\xa5" + expected + b"\xa5" * (257 - len(expected)))

    def test_file_bytes_for_path_fd_and_empty_path_queries(self):
        expected = struct.pack("<QQQIII4xQQQQqQqQqQ24x", 0, 11, 2, 0o100640,
                               0xabcd1234, 0x98765432, 0, 0x80000001, 1024, 1 << 35,
                               *self.stamps)
        path = self.request(b"child")
        for args in ((self.STAT, path, self.dest),
                     (self.LSTAT, path, self.dest),
                     (self.FSTAT, (1 << 32) | 3, self.dest),
                     (self.NEWFSTATAT, 4, path, self.dest, 0x800),
                     (self.NEWFSTATAT, 3, 0, self.dest, self.AT_EMPTY_PATH)):
            self.check_record(expected, *args)
        self.check_record(expected, self.NEWFSTATAT, 3, self.request(), self.dest, self.AT_EMPTY_PATH)
        self.assertEqual(struct.unpack_from("<Q", self.files, 4 * 32)[0], 71)
        self.assertEqual(struct.unpack_from("<Q", self.files, 3 * 32 + 24)[0], 24)

    def test_statx_basic_mask_timestamp_order_and_zero_reserved_bytes(self):
        expected = bytearray(256)
        struct.pack_into("<II8xIIIH2xQQQ", expected, 0, 0x17ff, 1024, 2, 0xabcd1234,
                         0x98765432, 0o100640, 11, 0x80000001, 1 << 35)
        for offset, pair in zip((64, 112, 96), ((-5, 901), (202, 87), (303, 65))):
            struct.pack_into("<qI", expected, offset, *pair)
        struct.pack_into("<Q", expected, 144, 1)  # The mount with the disk.
        self.check_record(expected, self.STATX, 3, self.request(), self.AT_EMPTY_PATH, 0, self.dest)
        # An absolute path ignores the bad dirfd. Both sync modes are legal separately.
        for flags in (0x2000, 0x4000):
            self.check_record(expected, self.STATX, 999, self.request(b"/child"),
                              flags, 0x7ff, self.dest)

    def test_symlink_policy_and_empty_path_cwd(self):
        self.child_directory()
        self.entries((11, b"child", 2), (12, b"alias", 7))
        self.count.value = 3
        c.memmove(self.base + 2048, b"child", 5)
        ROW.pack_into(self.ns, HEADER.size + 2 * ROW.size,
                      12, 0o120777, 0, 0, 1, 5, 0, self.base + 2048, self.root, 41, 7, 1)
        self.cwd.value = self.row
        path = self.request(b"/alias")
        for number, inode_number in ((self.STAT, 11), (self.LSTAT, 12)):
            self.assertEqual(self.syscall(number, path, self.dest), 0)
            self.assertEqual(c.c_uint64.from_address(self.dest + 8).value, inode_number)
        self.assertEqual(self.syscall(self.STATX, 4, self.request(b"alias"),
                                      self.AT_SYMLINK_NOFOLLOW, 0, self.dest), 0)
        self.assertEqual(c.c_uint64.from_address(self.dest + 32).value, 12)
        self.assertEqual(self.syscall(self.NEWFSTATAT, self.AT_FDCWD, 0, self.dest,
                                      self.AT_EMPTY_PATH), 0)
        self.assertEqual(c.c_uint64.from_address(self.dest + 8).value, 11)
        self.assertEqual(self.syscall(self.STATX, self.AT_FDCWD, self.request(),
                                      self.AT_EMPTY_PATH, 0, self.dest), 0)
        self.assertEqual(c.c_uint64.from_address(self.dest + 32).value, 11)
        self.assertEqual(self.syscall(self.FSTAT, 4, self.dest), 0)
        self.assertEqual(c.c_uint64.from_address(self.dest + 8).value, 2)

    def test_special_descriptors_do_not_follow_overlapping_slot_bits(self):
        empty = self.request()
        for state, mode, major, minor, block, inode in ((0x81, 0o020620, 4, 64, 4096, 0xffff0005),
                                           (0x14, 0o010600, 0, 0, 4096, 0),
                                           (0x24, 0o010600, 0, 0, 4096, 0),
                                           (0x31, 0o020666, 1, 5, 4096, 0xffff0001),
                                           (0xc4, 0o600, 0, 0, 4096, 0)):
            self.fds[5] = state
            stat = bytearray(144)
            struct.pack_into("<QQI", stat, 8, inode, 1, mode)
            struct.pack_into("<Q8xQ", stat, 40, major << 8 | minor, block)
            self.check_record(stat, self.FSTAT, 5, self.dest)
            statx = bytearray(256)
            struct.pack_into("<II8xI8xH", statx, 0, 0x17ff, block, 1, mode)
            struct.pack_into("<Q", statx, 32, inode)
            struct.pack_into("<II", statx, 128, major, minor)
            struct.pack_into("<Q", statx, 144, 1)
            self.check_record(statx, self.STATX, 5, empty, self.AT_EMPTY_PATH, 0, self.dest)

    def test_flag_path_descriptor_and_buffer_error_order(self):
        empty = self.request()
        for args, errno in (
            ((self.STATX, 3, 0, 0x6000, 0, 0), -22),
            ((self.STATX, 3, 0, 0, 1 << 31, 0), -22),
            ((self.STATX, 3, 0, self.AT_EMPTY_PATH, 0, 0), -14),
            ((self.NEWFSTATAT, 3, 0, 0, 0x2000), -22),
            ((self.NEWFSTATAT, 3, 0, 0, 0), -14),
            ((self.NEWFSTATAT, 3, empty, 0, 0), -2),
            ((self.FSTAT, self.AT_FDCWD, 0), -9),
            ((self.FSTAT, 3, 0), -14),
        ):
            self.assertEqual(self.syscall(*args), errno)
        self.assertEqual(self.syscall(self.STAT, self.request(b"missing"), 0), -2)
        self.assertEqual(self.syscall(self.NEWFSTATAT, 3, self.request(b"child"), 0, 0), -20)
        self.assertEqual(self.syscall(self.STAT, self.request(b"child", 143), self.dest), -14)
        self.assertEqual(bytes(self.output), b"\xa5" * 258)
        self.assertEqual(self.syscall(self.STATX, 3, self.request(writable=255),
                                      self.AT_EMPTY_PATH, 0, self.dest), -14)
        self.assertEqual(bytes(self.output), b"\xa5" * 258)

    def test_bad_slot_or_unpublished_node_never_writes_a_record(self):
        struct.pack_into("<I", self.files, 4 * 32 + 12, 0)
        self.assertEqual(self.syscall(self.FSTAT, 3, 0), -14)
        self.assertEqual(self.syscall(self.FSTAT, 3, self.dest), -9)
        struct.pack_into("<I", self.files, 4 * 32 + 12, 1)
        for node in (0, self.row + 1, self.row + ROW.size):
            struct.pack_into("<Q", self.files, 4 * 32 + 24, node)
            self.assertEqual(self.syscall(self.FSTAT, 3, self.dest), -5)
            self.assertEqual(bytes(self.output), b"\xa5" * 258)


class SnapshotCwdSyscallTests(SnapshotPathFixture):
    CHDIR, FCHDIR, GETCWD, CLOSE = 80, 81, 79, 3

    def open_child(self):
        self.child_directory()
        self.fds[3] = 0x87  # directory slot 3, FD_CLOEXEC
        struct.pack_into("<QIIQQ", self.files, 3 * 32, self.row, 1, 1, 0, 24)

    def assert_cwd(self, expected):
        output = c.create_string_buffer(64)
        self.map_segments((c.addressof(output), len(output), 2))
        self.assertEqual(self.syscall(self.GETCWD, c.addressof(output), len(output)),
                         len(expected) + 1)
        self.assertEqual(output.value, expected)

    def test_chdir_follows_final_symlink_and_relative_parent(self):
        self.child_directory()
        self.entries((11, b"child", 2), (12, b"alias", 7))
        self.count.value = 3
        c.memmove(self.base + 2048, b"child", 5)
        ROW.pack_into(self.ns, HEADER.size + 2 * ROW.size,
                      12, 0o120777, 0, 0, 1, 5, 0, self.base + 2048, self.root, 41, 7, 1)
        self.assertEqual(self.syscall(self.CHDIR, *self.paths(b"/alias")), 0)
        self.assertEqual(self.cwd.value, self.row)
        self.assert_cwd(b"/child")
        self.assertEqual(self.syscall(self.CHDIR, *self.paths(b"..")), 0)
        self.assertEqual(self.cwd.value, self.root)
        self.assert_cwd(b"/")

    def test_failed_path_walk_never_changes_cwd(self):
        self.cwd.value = self.root
        for name, error in ((b"child", -20), (b"missing", -2), (b"", -2), (b"a" * 4096, -36)):
            self.assertEqual(self.syscall(self.CHDIR, *self.paths(name)), error)
            self.assertEqual(self.cwd.value, self.root)
        self.assertEqual(self.syscall(self.CHDIR, 0), -14)
        self.assertEqual(self.cwd.value, self.root)

    def test_fchdir_uses_low_word_and_survives_the_last_close(self):
        self.open_child()
        before = bytes(self.files)
        self.assertEqual(self.syscall(self.FCHDIR, (1 << 32) | 3), 0)
        self.assertEqual(bytes(self.files), before)
        self.assertEqual(self.syscall(self.CLOSE, 3), 0)
        self.assertEqual(self.syscall(self.FCHDIR, 3), -9)
        self.assertEqual(self.cwd.value, self.row)
        self.assert_cwd(b"/child")
        self.assert_root_pairs(0)

    def test_fchdir_rejects_wrong_types_and_stale_descriptions(self):
        self.cwd.value = self.root
        for fd in (-100, 1024, 3):
            self.assertEqual(self.syscall(self.FCHDIR, fd), -9)
        for state in (1, 2, 0x0c, 0x14, 0x24, 0x44):
            self.fds[3] = state
            self.assertEqual(self.syscall(self.FCHDIR, 3), -20)
        self.fds[3] = 0x04
        self.assertEqual(self.syscall(self.FCHDIR, 3), -9)
        struct.pack_into("<QII", self.files, 0, self.row + 1, 1, 1)
        self.assertEqual(self.syscall(self.FCHDIR, 3), -5)
        self.assertEqual(self.cwd.value, self.root)

    def test_both_paths_check_current_search_permission_before_commit(self):
        self.open_child()
        self.cwd.value = self.root
        c.c_uint32.from_address(self.row + 4).value = 0o040744
        self.fsids[0], self.fsids[1] = 1000, 1000
        (path,) = self.paths(b"/child")
        for number, arg in ((self.CHDIR, path), (self.FCHDIR, 3)):
            self.assertEqual(self.syscall(number, arg), -13)
            self.assertEqual(self.cwd.value, self.root)
        self.caps.value = 1 << 2  # CAP_DAC_READ_SEARCH
        self.assertEqual(self.syscall(self.FCHDIR, 3), 0)
        self.assertEqual(self.cwd.value, self.row)


class SnapshotGetdents64SyscallTests(SnapshotPathFixture):
    def getdents(self, *arguments):
        return self.syscall(217, *arguments)

    def seek(self, *arguments):
        return self.syscall(8, *arguments)

    def setUp(self):
        super().setUp()
        self.child_directory((0, b"dead", 0), (12, b"long-name", 7), (0, b"", 0))
        self.fds[3], self.fds[4] = 0x87, 0x07  # dup, one with CLOEXEC
        self.slot = 3 * 32
        struct.pack_into("<QIIQQ", self.files, self.slot, self.row, 2, 1, 0, 0)
        self.position = c.c_uint64.from_buffer(self.files, self.slot + 24)
        self.atime = c.c_uint64.from_buffer(self.ns, self.times + TIMES.size)
        self.output = (c.c_ubyte * 514)()
        self.dest = c.addressof(self.output) + 1  # deliberately unaligned
        self.map_segments((self.dest, 512, 2))
        self.clear_output()

    def clear_output(self):
        c.memset(c.addressof(self.output), 0xa5, len(self.output))

    def assert_output(self, expected):
        self.assertEqual(bytes(self.output), b"\xa5" + expected
                         + b"\xa5" * (len(self.output) - 1 - len(expected)))

    def test_shared_cookies_deleted_records_padding_and_atime(self):
        self.assertEqual(self.getdents(3 + (1 << 32), self.dest, (1 << 32) + 48), 48)
        self.assert_output(struct.pack("<QqHB5s", 11, 12, 24, 4, b".")
                           + struct.pack("<QqHB5s", 2, 36, 24, 4, b".."))
        self.assertEqual(self.seek(4, 0, 1), 36)
        self.assertGreaterEqual(self.atime.value, 100)
        self.clear_output()
        self.assertEqual(self.getdents(4, self.dest, 32), 32)
        self.assert_output(struct.pack("<QqHB13s", 12, 1024, 32, 10, b"long-name"))
        self.assertEqual(self.position.value, 1024)
        self.atime.value = 7
        self.assertEqual(self.getdents(3, 0, 0), 0)
        self.assertEqual(self.atime.value, 7)
        self.assert_root_pairs(0)

    def test_failed_first_record_only_consumes_leading_tombstones(self):
        for count, address, error in ((31, 0, -22), (32, 0, -14), (32, (1 << 64) - 2, -14)):
            self.assertEqual(self.seek(3, 24, 0), 24)
            self.assertEqual(self.getdents(4, address, count), error)
            self.assertEqual(self.position.value, 36)
            self.assertEqual(self.atime.value, 0)
            self.assert_output(b"")
        self.assertEqual(self.getdents(3, self.dest, 32), 32)
        self.assertEqual(self.position.value, 1024)

    def test_fault_after_first_record_returns_only_complete_prefix(self):
        self.map_segments((self.dest, 47, 2))
        self.assertEqual(self.getdents(3, self.dest, 512), 24)
        self.assertEqual(self.position.value, 12)
        self.assert_output(struct.pack("<QqHB5s", 11, 12, 24, 4, b"."))
        self.assertGreaterEqual(self.atime.value, 100)

    def test_invalid_cookie_late_corruption_and_unlinked_eof(self):
        self.position.value = 4
        self.assertEqual(self.getdents(3, 0, 0), -5)
        self.assertEqual(self.position.value, 4)
        self.position.value = 0
        c.c_uint16.from_address(self.data.value + 56 + 4).value = 0
        self.assertEqual(self.getdents(3, self.dest, 24), -5)
        self.links.value = 0
        self.assertEqual(self.getdents(3, 0, 0), 0)
        self.assertEqual((self.position.value, self.atime.value), (0, 0))
        self.assert_output(b"")

    def test_legacy_long_name_with_checksum_tail(self):
        self.position.value = 24
        c.c_uint32.in_dll(self.lib, "ext4_dirent_has_filetype").value = 0
        name = b"x" * 255
        block = bytearray(directory(11, 2, (12, name, 1), size=1024, filetype=False))
        struct.pack_into("<H", block, 28, 1012 - 24)
        struct.pack_into("<IHBBI", block, 1012, 0, 12, 0, 0xde, 0)
        c.memmove(self.data.value, bytes(block), len(block))
        self.assertEqual(self.getdents(3, self.dest, 279), -22)
        self.assertEqual(self.getdents(3, self.dest, 280), 280)
        self.assert_output(struct.pack("<QqHB261s", 12, 1024, 280, 0, name))
        self.assertEqual(self.position.value, 1024)

    def test_descriptor_type_precedence_and_stale_rows(self):
        self.assertEqual(self.getdents(0, 0, 0), -20)
        self.assertEqual(self.getdents(5, 0, 0), -9)
        for state in (0x0c, 0x14, 0x24, 0x44):
            self.fds[5] = state  # regular file, pipes and eventfd with slot bit 2 set
            self.assertEqual(self.getdents(5, 0, 0), -20)
        struct.pack_into("<Q", self.files, self.slot, self.row + 1)
        self.assertEqual(self.getdents(3, 0, 0), -5)
        struct.pack_into("<I", self.files, self.slot + 12, 0)
        self.assertEqual(self.getdents(3, 0, 0), -9)
        self.assert_output(b"")

    def test_cross_block_lookahead_reloads_the_current_name(self):
        self.original(2048, kind=2)
        self.position.value = 24
        self.blocks[0] = directory(11, 2, (12, b"one", 1), size=1024)
        second = bytearray(directory(11, 2, (13, b"two", 7), size=1024))
        for offset in (0, 12):
            struct.pack_into("<I", second, offset, 0)
        self.blocks[1] = bytes(second)
        self.assertEqual(self.getdents(3, self.dest, 48), 48)
        self.assert_output(struct.pack("<QqHB5s", 12, 1048, 24, 8, b"one")
                           + struct.pack("<QqHB5s", 13, 2048, 24, 10, b"two"))
        self.assertEqual(self.position.value, 2048)
        self.assert_root_pairs(5)

    def test_refill_rechecks_the_cookie_before_exposing_a_name(self):
        self.original(1024, kind=2)
        self.position.value = 24
        self.blocks[0] = directory(11, 2, (12, b"one", 1), size=1024)
        _, transfer = self.callbacks

        @COPY_BLOCK
        def changed_block(pointer, logical, dest):
            status = transfer(pointer, logical, dest)
            if self.switches.value > 1:
                # A valid replacement block now ends with "..". The old
                # entry still exists in its padding, outside the chain.
                c.c_uint16.from_address(dest + 16).value = 1012
            return status

        struct.pack_into("<Q", self.ns, 40, c.cast(changed_block, c.c_void_p).value)
        self.assertEqual(self.getdents(3, self.dest, 24), -5)
        self.assertEqual((self.position.value, self.atime.value), (24, 0))
        self.assert_output(b"")
        self.assert_root_pairs(2)

    def test_refill_failure_after_prefix_leaves_pending_entry_untouched(self):
        self.original(2048, kind=2)
        self.blocks[0] = directory(11, 2, (12, b"one", 1), size=1024)
        self.blocks[1] = directory(11, 2, (13, b"two", 7), size=1024)
        _, transfer = self.callbacks

        @COPY_BLOCK
        def fail_lookahead(pointer, logical, dest):
            if logical == 1 and self.switches.value > 1:
                return -1
            return transfer(pointer, logical, dest)

        struct.pack_into("<Q", self.ns, 40, c.cast(fail_lookahead, c.c_void_p).value)
        self.assertEqual(self.getdents(3, self.dest, 512), 48)
        self.assert_output(struct.pack("<QqHB5s", 11, 12, 24, 4, b".")
                           + struct.pack("<QqHB5s", 2, 24, 24, 4, b".."))
        self.assertEqual(self.position.value, 24)
        self.assert_root_pairs(3)


class SnapshotUserReadTests(SnapshotIOFixture):
    @classmethod
    def setUpClass(cls):
        super().setUpClass()
        cls.read = cls.lib.ext4_user_read_range
        cls.read.argtypes = [c.c_void_p, c.c_uint64, c.c_uint64, c.c_void_p]
        cls.read.restype = c.c_int64

    def setUp(self):
        super().setUp()
        self.install_roots()
        self.failed = self.record(c.c_uint8, "ext4_writeback_failed")
        self.original(3 * 4096, block=4096)
        self.output = (c.c_uint8 * (3 * 4096 + 2))()
        c.memset(c.addressof(self.output), 0xA5, len(self.output))
        self.dest = c.addressof(self.output) + 1

    def assert_output(self, expected):
        self.assertEqual(bytes(self.output), b"\xa5" + expected
                         + b"\xa5" * (len(self.output) - 1 - len(expected)))

    def test_unbacked_file_uses_the_disk_even_in_a_dirty_snapshot(self):
        self.state.value = 1
        self.failed.value = 1
        self.holes.add(1)
        self.assertEqual(self.read(self.row, 9, 8195, self.dest), 8195)
        self.assert_output(b"A" * 4087 + bytes(4096) + b"C" * 12)
        self.assert_root_pairs(3)
        self.assertEqual([n for op, _, n in self.reads if op == "inode"], [1, 3, 5])
        self.assertEqual(self.data.value, 0)

    def test_a_file_in_memory_is_read_from_there_without_switching(self):
        self.data.value = self.base
        c.memmove(self.base, b"pinned content", 14)
        for state, failed in ((0, 0), (1, 0), (2, 0), (0, 1)):
            self.state.value, self.failed.value = state, failed
            self.assertEqual(self.read(self.row, 7, 7, self.dest), 7)
            self.assert_output(b"content")
        self.assertEqual(self.reads, [])
        self.assert_root_pairs(0)
        self.data.value = 0
        self.assertEqual(self.read(self.row, 7, 7, self.dest), 7)
        self.assert_output(b"A" * 7)
        self.assert_root_pairs(1)

    def test_failed_first_and_later_reads_restore_the_root_and_stop(self):
        self.missing.add(0)
        self.assertEqual(self.read(self.row, 0, 8192, self.dest), -5)
        self.assert_root_pairs(1)
        self.assert_output(b"")
        self.missing = {1}
        self.assertEqual(self.read(self.row, 0, 8192, self.dest), 4096)
        self.assert_root_pairs(3)
        self.assert_output(b"A" * 4096)

    def test_short_read_inside_a_chunk_copies_only_the_valid_prefix(self):
        self.original(8192, block=1024)
        self.missing.add(2)
        self.assertEqual(self.read(self.row, 1020, 6000, self.dest), 1028)
        self.assert_root_pairs(1)
        self.assert_output(b"A" * 4 + b"B" * 1024)

    def test_zero_eof_invalid_and_clipped_ranges(self):
        self.assertEqual(self.read(None, 0, 0, None), 0)
        self.assertEqual(self.read(self.row, 12288, 8, self.dest), 0)
        self.assertEqual(self.read(self.row, (1 << 64) - 1, 8, self.dest), 0)
        self.assertEqual(self.read(self.row + 1, 0, 8, self.dest), -5)
        self.assertEqual(self.read(self.row, 0, 8, None), -5)
        self.assertEqual(self.read(self.row, 0, 8, (1 << 64) - 2), -5)
        self.assert_root_pairs(0)
        self.assertEqual(self.read(self.row, 12285, 8, self.dest), 3)
        self.assert_output(b"CCC")
        self.assert_root_pairs(1)


class SnapshotMaterializationTests(SnapshotIOFixture):
    @classmethod
    def setUpClass(cls):
        super().setUpClass()
        cls.materialize = cls.lib.ext4_materialize_row
        cls.materialize.argtypes = [c.c_void_p]
        cls.materialize.restype = c.c_int64
        cls.user_fill = cls.lib.ext4_user_materialize_row
        cls.user_fill.argtypes = [c.c_void_p]
        cls.user_fill.restype = c.c_int64
        cls.user_resize = cls.lib.ext4_user_resize_file
        cls.user_resize.argtypes = [c.c_void_p, c.c_uint64]
        cls.user_resize.restype = c.c_int64

    def setUp(self):
        super().setUp()
        self.install_roots()

    def test_failed_tail_fill_is_reusable_and_never_published(self):
        self.original(1027, capacity=2048)
        self.missing.add(1)
        self.assertEqual(self.user_fill(self.row), -5)
        self.assert_root_pairs(1)
        self.assertEqual(self.reads, [("inode", 11, 1), ("block", 0, 1), ("block", 1, 1)])
        self.assertEqual((self.used.value, self.data.value), (2048, 0))
        self.assertEqual(self.free[:3], [1, 1, 0])
        self.assertEqual((self.state.value, self.dirty[1], self.saved[1]), (0, 0, 0))
        self.missing.clear()
        self.assertEqual(self.user_fill(self.row), 0)
        self.assert_root_pairs(2)
        self.assertEqual(self.free[:3], [0, 0, 0])
        self.assertEqual((self.used.value, self.data.value), (2048, self.base))
        self.assertEqual(c.string_at(self.base, 2048), b"A" * 1024 + b"BBB" + bytes(1021))
        self.assertEqual(self.user_fill(self.row), 0)
        self.assertEqual(len(self.reads), 6)
        self.assert_root_pairs(2)

    def test_kernel_directory_fill_releases_a_failed_interior_reservation(self):
        self.original(1024, kind=2, capacity=3072)
        self.used.value = 3072
        self.free[1] = 1
        self.blocks[0] = bytes(1024)
        self.assertEqual(self.materialize(self.row), -5)
        self.assertEqual((self.data.value, self.free[1]), (0, 1))
        self.blocks[0] = directory(11, 11, size=1024)
        self.assertEqual(self.materialize(self.row), 0)
        self.assertEqual((self.data.value, self.free[1]), (self.base + 1024, 0))
        self.assertEqual(c.string_at(self.data.value, 1024), self.blocks[0])
        self.assert_root_pairs(0)

    def test_empty_files_need_no_blocks_and_invalid_rows_do_no_io(self):
        self.original(0)
        for row in (None, self.row + 1, self.row + ROW.size):
            self.assertEqual(self.materialize(row), -5)
            self.assertEqual(self.user_fill(row), -5)
        self.assertEqual(self.reads, [])
        self.assertEqual(self.materialize(self.row), 0)
        self.assertEqual((self.used.value, self.data.value), (0, self.base))
        self.assert_root_pairs(0)

    def test_shrink_materializes_first_and_propagates_io_failure(self):
        self.original(2048)
        self.assertEqual(self.user_resize(self.row, 2048), 0)
        self.assertEqual(self.user_resize(self.row, 1 << 32), -28)
        self.assertEqual(self.reads, [])
        self.assert_root_pairs(0)
        self.missing.add(0)
        self.assertEqual(self.user_resize(self.row, 5), -5)
        self.assertEqual((self.data.value, self.size.value), (0, 2048))
        self.assert_root_pairs(1)
        self.missing.clear()
        self.assertEqual(self.user_resize(self.row, 5), 0)
        self.assertEqual((self.size.value, self.saved[1]), (5, 1024))
        self.assertEqual(c.string_at(self.data.value, 5), b"AAAAA")
        self.assertEqual((self.state.value, self.dirty[1]), (2, DATA | METADATA))
        self.assert_root_pairs(2)

    def test_full_arena_and_unsupported_kind_restore_the_process_root(self):
        self.original(4096, capacity=1024)
        self.assertEqual(self.user_fill(self.row), -28)
        # It tries again each time that other files may have given up room.
        pairs = self.switches.value // 2
        self.assertGreater(pairs, 0)
        self.assert_root_pairs(pairs)
        self.original(50, kind=7)
        self.assertEqual(self.user_fill(self.row), -5)
        self.assert_root_pairs(pairs + 1)
        self.assertEqual((self.used.value, self.data.value, self.reads), (0, 0, []))


class SnapshotTruncateSyscallTests(SnapshotPathFixture):
    @classmethod
    def setUpClass(cls):
        super().setUpClass()
        cls.truncate = cls.lib.kernel_user_truncate
        cls.truncate.argtypes = [c.c_uint64, c.c_uint64]
        cls.truncate.restype = c.c_int64
        cls.ftruncate = cls.lib.kernel_user_ftruncate
        cls.ftruncate.argtypes = [c.c_uint64, c.c_uint64]
        cls.ftruncate.restype = c.c_int64

    def open_writable_ext4_fd(self, fd=3, slot=0, flags=1):
        # The descriptor state byte is XOR-encoded; fd 3 has an all-zero
        # initial state. The per-open-description row retains the inode pointer.
        self.fds[fd] = 0x08 | slot
        base = slot * 32
        c.c_uint32.from_buffer(self.files, base + 12).value = 1
        c.c_uint32.from_buffer(self.files, base + 16).value = flags
        c.c_uint64.from_buffer(self.files, base + 24).value = self.row

    def test_truncate_checks_signed_size_then_resolves_and_resizes_path(self):
        self.assertEqual(self.truncate(0, 1 << 63), -22)
        self.assertEqual(self.reads, [])
        self.assert_root_pairs(0)
        (path,) = self.paths(b"child\0")
        self.assertEqual(self.truncate(path, 3), 0)
        self.assertEqual(self.size.value, 3)
        self.assertEqual(c.string_at(self.data.value, 3), b"AAA")
        # Path lookup and materialization each enter and leave the kernel root.
        self.assert_root_pairs(2)

    def test_truncate_preserves_directory_and_path_errors(self):
        before = self.snapshot()
        (root_path,) = self.paths(b"/\0")
        self.assertEqual(self.truncate(root_path, 0), -21)
        self.assert_root_pairs(1)
        (missing_path,) = self.paths(b"missing\0")
        self.assertEqual(self.truncate(missing_path, 0), -2)
        # Both lookups restore the process root. Neither reaches the resize.
        self.assert_root_pairs(2)
        self.assertEqual(self.reads, [])
        self.assertEqual(self.snapshot(), before)

    def test_ftruncate_checks_fd_before_signed_size_and_resizes_writable_description(self):
        self.assertEqual(self.ftruncate(9, 1 << 63), -9)
        self.assertEqual(self.ftruncate(0, 1), -22)
        self.open_writable_ext4_fd(flags=1)
        self.assertEqual(self.ftruncate(3, 3), 0)
        self.assertEqual(self.size.value, 3)
        self.assertEqual(c.string_at(self.data.value, 3), b"AAA")
        self.assert_root_pairs(1)

    def test_ftruncate_rejects_readonly_and_stale_descriptions(self):
        self.open_writable_ext4_fd(flags=0)
        self.assertEqual(self.ftruncate(3, 2), -22)
        c.c_uint32.from_buffer(self.files, 12).value = 0
        self.assertEqual(self.ftruncate(3, 2), -9)
        self.assert_root_pairs(0)


class SnapshotGrowthTests(SnapshotIOFixture):
    @classmethod
    def setUpClass(cls):
        super().setUpClass()
        cls.reserve = cls.lib.ext4_snapshot_allocate_growth
        cls.reserve.argtypes = [c.c_uint32]
        cls.reserve.restype = c.c_void_p
        cls.plan = cls.lib.ext4_snapshot_plan_directory
        cls.plan.argtypes = [c.c_void_p, c.c_uint32, c.c_uint32]
        cls.plan.restype = c.c_uint32
        cls.resize = cls.lib.ext4_snapshot_resize
        cls.resize.argtypes = [c.c_void_p, c.c_uint64]
        cls.resize.restype = c.c_int64

    def setUp(self):
        super().setUp()
        self.layout()

    def layout(self, block=4096, used=4096, capacity=4 * 1024 * 1024, size=5, kind=1):
        HEADER.pack_into(self.ns, 0, self.base, capacity, used, block, 128, 1, 0, 0, 0, 2, 128)
        ROW.pack_into(self.ns, HEADER.size + ROW.size, 11, 0, 0, 0, 1, size,
                      37, self.base, self.row, 21, kind, 1)
        c.memmove(self.base, b"abcde", 5)

    def snapshot(self):
        return (bytes(self.ns), bytes(self.free), bytes(self.saved), self.state.value,
                bytes(self.dirty), bytes(self.arena))

    def test_first_fit_and_then_the_tail(self):
        for block in (1024, 2048, 4096):
            self.layout(block=block, used=len(self.arena) - 2 * block)
            tail = len(self.arena) // block - 2
            free = {1, 3, 4, 5, 8, 9}
            c.memset(c.addressof(self.free), 0, len(self.free))
            for index in free:
                self.free[index] = 1
            used = tail
            for count, place in ((2, 3), (3, None), (1, 1), (2, 8), (2, tail), (1, 5), (1, None)):
                with self.subTest(block=block, count=count, place=place):
                    address = self.reserve(count * block)
                    if place is None:
                        self.assertIsNone(address)
                    else:
                        self.assertEqual(address, self.base + place * block)
                        free -= set(range(place, place + count))
                        if place == tail:
                            used += count
                    self.assertEqual(self.used.value, used * block)
                    self.assertEqual({i for i, flag in enumerate(self.free) if flag}, free)

    def test_plan_releases_the_parent_only_in_the_simulated_map(self):
        # The parent needs two blocks. The child can have the one that it leaves.
        for remaining in (0, 1, 2, 3):
            used = len(self.arena) - remaining * 4096
            self.layout(used=used, size=4096, kind=2)
            for child in (0, 4096, 8192):
                with self.subTest(remaining=remaining, child=child):
                    before = self.snapshot()
                    self.assertEqual(self.plan(self.row, 8192, child), remaining >= 2 and child <= 4096)
                    self.assertEqual(self.snapshot(), before)

    def test_directory_commit_reuses_old_parent_and_keeps_cookies(self):
        # Something else is behind the directory, so it has to move.
        self.layout(used=8192, capacity=16384, size=4096, kind=2)
        self.assertEqual(self.plan(self.row, 8192, 4096), 1)
        self.assertEqual(self.resize(self.row, 8192), 0)
        self.assertEqual(self.state.value, 2)
        self.assertEqual(self.saved[1], 8192)
        self.assertEqual(self.dirty[1], DATA | METADATA)
        self.assertEqual(self.used.value, 16384)
        self.assertEqual(self.free[0], 1)
        self.assertEqual(self.reserve(4096), self.base)
        row = ROW.unpack_from(self.ns, HEADER.size + ROW.size)
        self.assertEqual(row[5:10], (8192, 16, self.base + 8192, self.row, 21))
        self.assertEqual(c.string_at(row[7], 5), b"abcde")

    def test_relocation_truncation_regrowth_and_dirty_policy(self):
        self.layout(used=6 * 4096, capacity=6 * 4096)
        self.free[3] = self.free[4] = 1
        self.dirty[1] = 8
        c.memset(self.base + 3 * 4096, 0xA5, 8192)
        self.assertEqual(self.resize(self.row, 4097), 0)
        dst = self.base + 3 * 4096
        # A page in the disk's format has zeros behind the end of the file.
        self.assertEqual(c.string_at(dst, 8192), b"abcde" + bytes(8187))
        self.assertEqual(self.saved[1], 8192)
        self.assertEqual(self.free[:6], [1, 0, 0, 0, 0, 0])
        self.assertEqual((self.state.value, self.dirty[1]), (2, 8 | DATA | METADATA))
        self.assertEqual(ROW.unpack_from(self.ns, HEADER.size + ROW.size)[6:8], (16, dst))
        self.assertEqual(self.resize(self.row, 2), 0)
        # The rest is free, and is taken again.
        self.assertEqual((self.saved[1], self.free[3], self.free[4]), (4096, 0, 1))
        self.assertEqual(self.resize(self.row, 8192), 0)
        self.assertEqual(c.string_at(dst, 8192), b"ab" + bytes(8190))
        self.assertEqual(self.free[4], 0)
        self.assertEqual(self.saved[1], 8192)
        self.state.value = 1
        self.assertEqual(self.resize(self.row, 0), 0)
        self.assertEqual(ROW.unpack_from(self.ns, HEADER.size + ROW.size)[5:8], (0, 0, dst))
        self.assertEqual((self.state.value, self.dirty[1]), (1, 8 | DATA | METADATA))

    def test_a_file_that_moves_can_overlap_its_old_place(self):
        self.layout(used=4096, capacity=4 * 4096)
        self.free[0] = 1
        ROW.pack_into(self.ns, HEADER.size + ROW.size, 11, 0, 0, 0, 1, 8192, 37, self.base + 4096,
                      self.row, 21, 1, 1)
        self.used.value = 4 * 4096
        text = bytes(range(256)) * 32
        c.memmove(self.base + 4096, text, 8192)
        self.assertEqual(self.resize(self.row, 3 * 4096), 0)
        self.assertEqual(ROW.unpack_from(self.ns, HEADER.size + ROW.size)[7], self.base)
        self.assertEqual(c.string_at(self.base, 3 * 4096), text + bytes(4096))
        self.assertEqual((self.free[:4], self.saved[1]), ([0, 0, 0, 0], 3 * 4096))

    def test_regular_resize_calls_the_timestamp_entry_only_on_change(self):
        self.hz.value = 1 << 40
        self.epoch.value = 100
        before = self.snapshot()
        self.assertEqual(self.resize(self.row, 5), 0)
        self.assertEqual(self.snapshot(), before)
        self.assertEqual(self.resize(self.row, 6), 0)
        self.assertEqual(self.dirty[1], DATA | METADATA)
        times = TIMES.unpack_from(self.ns, HEADER.size + NODES * ROW.size + TIMES.size)
        self.assertEqual(times[:2], (0, 0))
        self.assertEqual(times[2:4], times[4:6])
        self.assertGreaterEqual(times[2], 100)

    def test_failed_or_malformed_requests_change_nothing(self):
        self.layout(used=4096, capacity=4096)
        before = self.snapshot()
        for row in (None, self.row - 1, self.row + ROW.size):
            self.assertEqual(self.resize(row, 1), -28)
            self.assertEqual(self.plan(row, 4096, 0), 0)
        for size in (4097, 4 * 1024 * 1024 + 1, (1 << 64) - 1):
            self.assertEqual(self.resize(self.row, size), -28)
        for amount in (0, 4095, 8192, (1 << 32) - 1):
            self.assertIsNone(self.reserve(amount))
        self.assertEqual(self.snapshot(), before)
        self.free[0] = 1
        before = self.snapshot()
        self.assertEqual(self.resize(self.row, 100), -28)
        self.assertEqual(self.snapshot(), before)


class Ext4PermissionRegisterContractTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.library = rust_harness.load()

        cls.node_permission = cls.library.ext4_node_permission
        cls.node_permission.argtypes = [c.c_void_p, c.c_uint32, c.c_uint32]
        cls.node_permission.restype = c.c_int64
        cls.mutation_permission = cls.library.ext4_mutation_permission
        cls.mutation_permission.argtypes = [c.c_void_p, c.c_void_p]
        cls.mutation_permission.restype = c.c_int64

        cls.node_probe = cls.library.ext4_permissions_node_register_probe
        cls.node_probe.argtypes = [c.c_void_p, c.c_uint32, c.c_uint32]
        cls.node_probe.restype = c.c_uint32
        cls.mutation_probe = cls.library.ext4_permissions_mutation_register_probe
        cls.mutation_probe.argtypes = [c.c_void_p, c.c_void_p]
        cls.mutation_probe.restype = c.c_uint32

        cls.fsids = (c.c_uint32 * 2).in_dll(cls.library, "kernel_user_fsids")
        cls.effective_caps = c.c_uint64.in_dll(
            cls.library, "kernel_user_test_effective_caps"
        )
        cls.permitted_caps = c.c_uint64.in_dll(
            cls.library, "kernel_user_test_permitted_caps"
        )

    def setUp(self):
        self.fsids[0], self.fsids[1] = 1000, 2000
        self.effective_caps.value = 0
        self.permitted_caps.value = 0

    @staticmethod
    def node(mode, uid=0, gid=0, kind=1):
        record = c.create_string_buffer(64)
        struct.pack_into("<IIII", record, 0, 1, mode, uid, gid)
        struct.pack_into("<I", record, 56, kind)
        return record

    def test_node_permission_wrapper_preserves_rdi_and_rsi(self):
        owner = self.node(0o100400, uid=1000, gid=3000)
        self.assertEqual(self.node_probe(c.byref(owner), 4, 0), 1)
        self.assertEqual(self.node_permission(c.byref(owner), 4, 0), 0)
        self.assertEqual(self.node_permission(c.byref(owner), 2, 0), -13)

    def test_mutation_permission_wrapper_preserves_parent_and_victim_registers(self):
        parent = self.node(0o041777, uid=1000, gid=2000, kind=2)
        victim = self.node(0o100600, uid=2000, gid=4000)
        self.fsids[0], self.fsids[1] = 3000, 4000
        self.assertEqual(self.mutation_probe(c.byref(parent), c.byref(victim)), 1)
        self.assertEqual(
            self.mutation_permission(c.byref(parent), c.byref(victim)),
            -1,
        )


class SnapshotReusableRowTests(unittest.TestCase):
    NAMESPACE_BYTES = CONTEXT_SIZE

    @classmethod
    def setUpClass(cls):
        cls.library = rust_harness.load()
        cls.reusable = cls.library.ext4_snapshot_reusable_row
        cls.reusable.argtypes = []
        cls.reusable.restype = c.c_void_p
        cls.namespace = (c.c_uint8 * cls.NAMESPACE_BYTES).in_dll(
            cls.library, "ext4_namespace"
        )
        cls.cwd = c.c_uint64.in_dll(cls.library, "kernel_user_cwd_node")
        cls.descriptors = (c.c_uint8 * 256).in_dll(
            cls.library, "kernel_user_ext4_files"
        )

    def setUp(self):
        c.memset(c.addressof(self.namespace), 0, self.NAMESPACE_BYTES)
        c.memset(c.addressof(self.descriptors), 0, 256)
        self.cwd.value = 0
        self.nodes = c.addressof(self.namespace) + 56
        c.c_uint32.from_address(c.addressof(self.namespace) + 48).value = NODES
        for index in range(NODES):
            row = self.nodes + index * 64
            inode_number = 2 if index == 0 else 10 + index
            kind = 2 if index == 0 else 1
            links = 2 if index == 0 else 1
            c.c_uint32.from_address(row).value = inode_number
            c.c_uint32.from_address(row + 16).value = links
            c.c_uint32.from_address(row + 56).value = kind
            c.c_uint64.from_address(row + 40).value = self.nodes

    def row(self, index):
        return self.nodes + index * 64

    def set_row(self, index, *, inode=None, links=None, kind=None, parent=None):
        row = self.row(index)
        if inode is not None:
            c.c_uint32.from_address(row).value = inode
        if links is not None:
            c.c_uint32.from_address(row + 16).value = links
        if kind is not None:
            c.c_uint32.from_address(row + 56).value = kind
        if parent is not None:
            c.c_uint64.from_address(row + 40).value = parent

    def set_fd(self, slot, row, *, in_use=True, directory=False):
        base = c.addressof(self.descriptors) + slot * 32
        c.c_uint32.from_address(base + 12).value = int(in_use)
        pointer_offset = 0 if directory else 24
        c.c_uint64.from_address(base + pointer_offset).value = row

    def test_reclaimed_empty_slot_is_reused_before_later_detached_rows(self):
        self.set_row(1, inode=11, links=1)
        self.set_row(2, inode=0, links=0)
        self.set_row(3, inode=13, links=0)
        self.assertEqual(self.reusable(), self.row(2))

    def test_detached_rows_held_by_cwd_directory_fd_or_file_fd_are_skipped(self):
        for index in range(1, 6):
            self.set_row(index, inode=10 + index, links=0)
        self.set_row(1, inode=10, links=0)  # Reserved low inode.
        self.set_row(2, links=1)            # Still linked.
        self.cwd.value = self.row(3)
        self.set_fd(0, self.row(4), directory=True)
        self.set_fd(4, self.row(5), directory=False)
        self.set_row(6, links=0)
        self.assertEqual(self.reusable(), self.row(6))

    def test_detached_directory_ancestors_are_retained_for_descendant_dotdot(self):
        self.set_row(1, inode=11, links=0, kind=2, parent=self.nodes)
        self.set_row(2, inode=12, links=0, kind=2, parent=self.row(1))
        self.set_row(3, inode=13, links=0, kind=2, parent=self.row(2))
        self.set_row(4, inode=14, links=1, parent=self.nodes)
        self.assertEqual(self.reusable(), self.row(3))

    def test_first_candidate_is_returned_without_writing_any_state(self):
        self.set_row(1, links=0)
        self.set_row(2, inode=0, links=0)
        self.set_fd(3, self.row(1), in_use=False, directory=True)
        self.set_fd(7, self.row(1), in_use=False)
        before = bytes(self.namespace), bytes(self.descriptors), self.cwd.value
        self.assertEqual(self.reusable(), self.row(1))
        self.assertEqual(before, (bytes(self.namespace), bytes(self.descriptors), self.cwd.value))

    def test_last_slots_use_their_own_descriptor_partitions(self):
        self.set_row(1, links=0, kind=2, parent=self.row(1))
        self.set_row(2, links=0)
        self.set_fd(3, self.row(1), directory=True)
        self.set_fd(7, self.row(2))
        self.assertIsNone(self.reusable())
        self.set_fd(3, self.row(1), in_use=False, directory=True)
        self.assertEqual(self.reusable(), self.row(1))

    def test_only_published_directory_children_retain_a_parent(self):
        self.set_row(1, links=0, kind=2)
        self.set_row(2, kind=1, parent=self.row(1))
        self.set_row(3, kind=2, parent=self.row(1))
        count = c.c_uint32.from_address(c.addressof(self.namespace) + 48)
        count.value = 3
        self.assertEqual(self.reusable(), self.row(1))
        count.value = 4
        self.assertIsNone(self.reusable())

    def test_no_candidate_and_corrupt_namespace_count_fail_closed(self):
        self.assertIsNone(self.reusable())
        self.set_row((NODES - 1), links=0)
        count = c.c_uint32.from_address(c.addressof(self.namespace) + 48)
        self.assertEqual(self.reusable(), self.row((NODES - 1)))
        for length in (0, 127, 129, 0xFFFFFFFF):
            with self.subTest(count=length):
                count.value = length
                self.assertIsNone(self.reusable())


class SyscallBoundaryReclaimTests(unittest.TestCase):
    NAMESPACE_BYTES = 56 + NODES * (64 + 48)

    @classmethod
    def setUpClass(cls):
        cls.library = rust_harness.load()
        cls.reclaim = cls.library.ext4_reclaim_at_syscall_boundary
        cls.reclaim.argtypes = []
        cls.reclaim.restype = None
        cls.namespace = (c.c_uint8 * cls.NAMESPACE_BYTES).in_dll(
            cls.library, "ext4_namespace"
        )
        cls.sparse = c.c_uint8.in_dll(cls.library, "ext4_namespace_sparse")
        cls.dirty = c.c_uint8.in_dll(cls.library, "kernel_user_snapshot_dirty")
        cls.writeback_failed = c.c_uint8.in_dll(cls.library, "ext4_writeback_failed")
        cls.dirty_rows = (c.c_uint8 * NODES).in_dll(
            cls.library, "ext4_snapshot_dirty_rows"
        )
        cls.capacities = (c.c_uint32 * NODES).in_dll(
            cls.library, "ext4_snapshot_capacities"
        )
        cls.protected = (c.c_uint8 * NODES).in_dll(
            cls.library, "ext4_reclaim_protected"
        )
        cls.cwd = c.c_uint64.in_dll(cls.library, "kernel_user_cwd_node")
        cls.descriptors = (c.c_uint8 * 256).in_dll(
            cls.library, "kernel_user_ext4_files"
        )

    def setUp(self):
        c.memset(c.addressof(self.namespace), 0, self.NAMESPACE_BYTES)
        c.memset(c.addressof(self.dirty_rows), 0, NODES)
        c.memset(c.addressof(self.capacities), 0, NODES * c.sizeof(c.c_uint32))
        c.memset(c.addressof(self.protected), 0, NODES)
        c.memset(c.addressof(self.descriptors), 0, 256)
        c.c_uint32.in_dll(self.library, "EXT4_FREE_ROWS").value = 0
        self.sparse.value = 1
        self.dirty.value = 0
        self.writeback_failed.value = 0
        self.cwd.value = 0

        self.namespace_base = c.addressof(self.namespace)
        self.nodes = self.namespace_base + 56
        c.c_uint32.from_address(self.namespace_base + 48).value = NODES

        # Row zero is the permanent root. The remaining rows are unbacked
        # regular-file metadata eligible for conservative reclamation.
        for index in range(NODES):
            row = self.nodes + index * 64
            inode_number = 2 if index == 0 else 11 + index
            kind = 2 if index == 0 else 1
            mode = 0o040755 if index == 0 else 0o100644
            c.c_uint32.from_address(row).value = inode_number
            c.c_uint32.from_address(row + 4).value = mode
            c.c_uint32.from_address(row + 16).value = 2 if index == 0 else 1
            c.c_uint64.from_address(row + 40).value = self.nodes
            c.c_uint32.from_address(row + 56).value = kind
            c.c_uint32.from_address(row + 60).value = 1

    def inode_at(self, index):
        return c.c_uint32.from_address(self.nodes + index * 64).value

    def test_clean_high_water_reclamation_pins_dirty_capacity_cwd_and_fd_rows(self):
        self.dirty_rows[1] = 1
        self.capacities[2] = 4096
        self.cwd.value = self.nodes + 3 * 64

        # First directory FD pins row four.
        c.c_uint32.from_address(c.addressof(self.descriptors) + 12).value = 1
        c.c_uint64.from_address(c.addressof(self.descriptors)).value = self.nodes + 4 * 64

        # First regular-file FD is in the second partition and pins row five.
        file_slot = 4 * 32
        c.c_uint32.from_address(c.addressof(self.descriptors) + file_slot + 12).value = 1
        c.c_uint64.from_address(c.addressof(self.descriptors) + file_slot + 24).value = self.nodes + 5 * 64

        self.reclaim()

        for index in range(1, 6):
            self.assertNotEqual(self.inode_at(index), 0, index)
            self.assertEqual(self.protected[index], 1, index)
        # The first eligible unpinned rows make room for the paths of one call.
        self.assertEqual([self.inode_at(index) for index in range(6, 70)], [0] * 64)
        self.assertNotEqual(self.inode_at(70), 0)

    def test_with_unsaved_changes_other_rows_are_reclaimed(self):
        self.dirty.value = 2
        for index in range(1, 5):
            self.dirty_rows[index] = 1 << index
        self.reclaim()
        for index in range(5):
            self.assertNotEqual(self.inode_at(index), 0, index)
        self.assertEqual([self.inode_at(index) for index in range(5, 69)], [0] * 64)
        self.assertNotEqual(self.inode_at(69), 0)

    def test_reclamation_is_disabled_for_a_full_mount_failed_writeback_and_enough_free_rows(self):
        gates = (
            ("sparse", 0),
            ("writeback_failed", 1),
        )
        for field, value in gates:
            with self.subTest(gate=field):
                self.setUp()
                getattr(self, field).value = value
                self.reclaim()
                self.assertNotEqual(self.inode_at(1), 0)
                self.assertNotEqual(self.inode_at(2), 0)

        self.setUp()
        c.c_uint32.from_address(self.namespace_base + 48).value = NODES - 16
        self.reclaim()
        self.assertNotEqual(self.inode_at(1), 0)
        self.assertNotEqual(self.inode_at(2), 0)

    def test_unaligned_or_out_of_namespace_cwd_and_fd_pointers_do_not_pin_rows(self):
        self.cwd.value = self.nodes + 1
        c.c_uint32.from_address(c.addressof(self.descriptors) + 12).value = 1
        c.c_uint64.from_address(c.addressof(self.descriptors)).value = self.nodes + NODES * 64
        file_slot = 4 * 32
        c.c_uint32.from_address(c.addressof(self.descriptors) + file_slot + 12).value = 1
        c.c_uint64.from_address(c.addressof(self.descriptors) + file_slot + 24).value = self.nodes + 2 * 64 + 1

        self.reclaim()
        self.assertEqual(self.inode_at(1), 0)
        self.assertEqual(self.inode_at(2), 0)
        self.assertEqual(self.protected[1], 0)
        self.assertEqual(self.protected[2], 0)

    def test_rows_are_only_searched_when_few_are_free(self):
        self.reclaim()
        self.assertEqual(self.inode_at(1), 0)
        c.c_uint32.from_address(self.nodes + 64).value = 12
        self.reclaim()
        self.assertEqual(self.inode_at(1), 12)


class SnapshotReadlinkSyscallTests(SnapshotPathFixture):
    @classmethod
    def setUpClass(cls):
        super().setUpClass()
        cls.readlink = cls.lib.kernel_user_readlink_compat
        cls.readlink.argtypes = [c.c_uint64, c.c_int32, c.c_uint64, c.c_uint64]
        cls.readlink.restype = c.c_int64

    def install_symlink(self, target=b"original/target"):
        self.target = c.create_string_buffer(target)
        ROW.pack_into(
            self.ns,
            HEADER.size + ROW.size,
            11, 0o120777, 0, 0, 1, len(target), 0,
            c.addressof(self.target), self.root, 25, 7, 1,
        )
        self.entries((11, b"link", 7))

    def request(self, path=b"link", capacity=24):
        (path_address,) = self.paths(path + b"\0")
        self.output = (c.c_uint8 * capacity)(*([0xA5] * capacity))
        self.map_segments(
            (path_address, len(self.user_paths[0]), 4),
            (c.addressof(self.output), capacity, 2),
        )
        return path_address, c.addressof(self.output)

    def open_root_directory(self, fd=3):
        self.fds[fd] = 0x04  # FD_EXT4_DIR | slot 0
        record = c.addressof(self.files)
        c.c_uint64.from_address(record).value = self.root
        c.c_uint32.from_address(record + 8).value = 1
        c.c_uint32.from_address(record + 12).value = 1

    def test_readlink_copies_the_full_target_without_a_terminator(self):
        target = b"original/target"
        self.install_symlink(target)
        path, output = self.request(capacity=24)

        self.assertEqual(self.readlink(path, -100, output, 24), len(target))
        self.assertEqual(c.string_at(output, len(target)), target)
        self.assertEqual(c.string_at(output + len(target), 24 - len(target)),
                         b"\xA5" * (24 - len(target)))

    def test_readlink_returns_only_the_requested_prefix(self):
        target = b"0123456789"
        self.install_symlink(target)
        path, output = self.request(capacity=4)

        self.assertEqual(self.readlink(path, -100, output, 4), 4)
        self.assertEqual(c.string_at(output, 4), b"0123")

    def test_readlinkat_accepts_a_directory_descriptor(self):
        target = b"relative-target"
        self.install_symlink(target)
        self.open_root_directory()
        path, output = self.request(capacity=24)

        self.assertEqual(self.readlink(path, 3, output, 24), len(target))
        self.assertEqual(c.string_at(output, len(target)), target)

    def test_readlink_rejects_invalid_count_and_non_symlink_nodes(self):
        self.install_symlink()
        path, output = self.request(capacity=24)
        self.assertEqual(self.readlink(path, -100, output, 0), -22)
        self.assertEqual(self.readlink(path, -100, output, 0xFFFFFFFF), -22)

        c.c_uint32.from_address(self.row + 56).value = 1
        self.entries((11, b"link", 1))
        self.assertEqual(self.readlink(path, -100, output, 24), -22)

    def test_readlink_validates_the_output_range_and_path(self):
        self.install_symlink()
        path, _output = self.request(capacity=24)
        self.assertEqual(self.readlink(path, -100, 0, 24), -14)

        missing, output = self.request(path=b"missing", capacity=24)
        self.assertEqual(self.readlink(missing, -100, output, 24), -2)


if __name__ == "__main__":
    unittest.main()
