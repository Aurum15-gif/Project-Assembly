#!/usr/bin/env python3
"""Call the kernel's system calls and /init helpers from the host."""
from __future__ import annotations

import ctypes
import struct
import unittest

import rust_harness
from rust_harness import SyscallFrame as _SyscallFrame

LINUX_SYS_GETTIMEOFDAY = 96
LINUX_SYS_TIMES = 100
LINUX_SYS_ADJTIMEX = 159
LINUX_SYS_SETTIMEOFDAY = 164
LINUX_SYS_SETHOSTNAME = 170
LINUX_SYS_SETDOMAINNAME = 171
LINUX_SYS_TIME = 201
LINUX_SYS_CLOCK_SETTIME = 227
LINUX_SYS_CLOCK_GETTIME = 228
LINUX_SYS_CLOCK_GETRES = 229
LINUX_SYS_MBIND = 237
LINUX_SYS_SET_MEMPOLICY = 238
LINUX_SYS_GET_MEMPOLICY = 239
LINUX_BINPRM_BUF_SIZE = 256
LINUX_SYS_MIGRATE_PAGES = 256
LINUX_SYS_MOVE_PAGES = 279
LINUX_SYS_CLOCK_ADJTIME = 305
LINUX_SYS_SET_MEMPOLICY_HOME_NODE = 450
ENOEXEC = 8


class _UserBreakSegment(ctypes.Structure):
    _fields_ = [
        ("file_offset", ctypes.c_uint64),
        ("virtual_address", ctypes.c_uint64),
        ("file_size", ctypes.c_uint64),
        ("memory_size", ctypes.c_uint64),
        ("flags", ctypes.c_uint32),
        ("reserved", ctypes.c_uint32),
        ("alignment", ctypes.c_uint64),
    ]


class _UserBreakPlan(ctypes.Structure):
    _fields_ = [
        ("image_size", ctypes.c_uint64),
        ("entry_point", ctypes.c_uint64),
        ("segment_count", ctypes.c_uint32),
        ("flags", ctypes.c_uint32),
        ("image_type", ctypes.c_uint32),
        ("reserved", ctypes.c_uint32),
        ("load_bias", ctypes.c_uint64),
        ("interpreter_offset", ctypes.c_uint64),
        ("interpreter_size", ctypes.c_uint64),
        ("dynamic_offset", ctypes.c_uint64),
        ("dynamic_size", ctypes.c_uint64),
        ("dynamic_virtual_address", ctypes.c_uint64),
        ("segments", _UserBreakSegment * 16),
    ]


class RustBrkSyscallTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.library = rust_harness.load()
        cls.brk = cls.library.kernel_user_brk
        cls.brk.argtypes = [ctypes.c_uint64] * 4
        cls.brk.restype = ctypes.c_uint64

    def setUp(self):
        self.heap = (ctypes.c_uint8 * 34)(*([0xAB] * 34))
        self.base = ctypes.addressof(self.heap) + 1
        self.limit = self.base + 32

    def test_shrink_then_regrow_clears_only_exposed_bytes(self):
        base, limit = self.base, self.limit
        self.assertEqual(self.brk(limit, base + 3, base, limit), base + 3)
        self.assertEqual(bytes(self.heap), b"\xab" * 34)
        self.assertEqual(self.brk(base + 3, base + 11, base, limit), base + 11)
        self.assertEqual(bytes(self.heap), b"\xab" * 4 + bytes(8) + b"\xab" * 22)
        self.assertEqual(self.brk(base + 11, base, base, limit), base)
        self.assertEqual(self.brk(base, limit, base, limit), limit)
        self.assertEqual(bytes(self.heap), b"\xab" + bytes(32) + b"\xab")

    def test_queries_and_rejected_requests_leave_heap_unchanged(self):
        current = self.base + 7
        for address in (0, current, self.base - 1, self.limit + 1, 2**64 - 1):
            with self.subTest(address=address):
                self.assertEqual(self.brk(current, address, self.base, self.limit), current)
        self.assertEqual(bytes(self.heap), b"\xab" * 34)

    def test_invalid_current_break_cannot_extend_the_write_range(self):
        for current in (self.base - 1, self.limit + 1):
            self.assertEqual(self.brk(current, self.limit, self.base, self.limit), current)
        self.assertEqual(bytes(self.heap), b"\xab" * 34)


class RustUserInitialBreakTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.library = rust_harness.load()
        cls.plan = _UserBreakPlan.in_dll(cls.library, "kernel_elf64_test_plan")
        cls.image_segments = ctypes.c_uint32.in_dll(
            cls.library, "kernel_user_image_segments"
        )
        cls.initial_break = cls.library.kernel_user_initial_break
        cls.initial_break.argtypes = []
        cls.initial_break.restype = ctypes.c_uint64
        cls.range_readable = cls.library.kernel_user_range_readable
        cls.range_writable = cls.library.kernel_user_range_writable
        for function in (cls.range_readable, cls.range_writable):
            function.argtypes = [ctypes.c_uint64, ctypes.c_uint64]
            function.restype = ctypes.c_uint32

    def setUp(self):
        ctypes.memset(ctypes.addressof(self.plan), 0, ctypes.sizeof(self.plan))
        self.plan.flags = 1
        self.image_segments.value = 0

    def test_exports_page_rounded_break_for_only_the_image_segments(self):
        self.plan.segment_count = 3
        self.image_segments.value = 2
        self.plan.segments[0].virtual_address = 0x400123
        self.plan.segments[0].memory_size = 0x1A00
        self.plan.segments[1].virtual_address = 0x200000
        self.plan.segments[1].memory_size = 0x234
        self.plan.segments[2].virtual_address = 0x7FFF00000000
        self.plan.segments[2].memory_size = 0x1000
        self.assertEqual(self.initial_break(), 0x402000)

    def test_exports_zero_for_invalid_plan_or_segment_counts(self):
        self.plan.segment_count = 1
        self.image_segments.value = 2
        self.assertEqual(self.initial_break(), 0)
        self.image_segments.value = 0
        self.plan.flags = 0
        self.assertEqual(self.initial_break(), 0)
        self.plan.flags = 1
        self.plan.segment_count = 17
        self.assertEqual(self.initial_break(), 0)

    def test_exports_zero_when_segment_end_overflows(self):
        self.plan.segment_count = 1
        self.image_segments.value = 1
        self.plan.segments[0].virtual_address = (1 << 64) - 101
        self.plan.segments[0].memory_size = 200
        self.assertEqual(self.initial_break(), 0)

    def test_exports_readable_and_writable_single_segment_checks(self):
        self.plan.segment_count = 3
        self.plan.segments[0].virtual_address = 0x400000
        self.plan.segments[0].memory_size = 0x1000
        self.plan.segments[0].flags = 4
        self.plan.segments[1].virtual_address = 0x600000
        self.plan.segments[1].memory_size = 0x1000
        self.plan.segments[1].flags = 2
        self.plan.segments[2].virtual_address = 0x401000
        self.plan.segments[2].memory_size = 0x1000
        self.plan.segments[2].flags = 4
        self.assertEqual(self.range_readable(0x400100, 0x20), 1)
        self.assertEqual(self.range_readable(0x400FF0, 0x10), 1)
        self.assertEqual(self.range_readable(0x400FF0, 0x20), 0)
        self.assertEqual(self.range_readable(0x600100, 0x20), 0)
        self.assertEqual(self.range_writable(0x600100, 0x20), 1)
        self.assertEqual(self.range_writable(0x400100, 0x20), 0)
        self.assertEqual(self.range_readable((1 << 64) - 8, 16), 0)
        self.plan.segments[0].virtual_address = (1 << 64) - 9
        self.plan.segments[0].memory_size = 16
        self.assertEqual(self.range_readable((1 << 64) - 5, 0), 0)


class RustMincoreTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.library = rust_harness.load()
        cls.mincore = cls.library.kernel_user_mincore
        cls.mincore.argtypes = [ctypes.c_uint64] * 3
        cls.mincore.restype = ctypes.c_int64

    def setUp(self):
        self.storage = ctypes.create_string_buffer(0x4000)
        self.address = (ctypes.addressof(self.storage) + 0xFFF) & ~0xFFF
        self.plan = _install_user_plan(self, (self.address, 0x3000, 4), (0, 0, 2))

    def map_vector(self, vector):
        self.plan.segments[1].virtual_address = ctypes.addressof(vector)
        self.plan.segments[1].memory_size = ctypes.sizeof(vector)

    def test_marks_every_rounded_page_resident_in_native_buffer(self):
        address = self.address
        vector = (ctypes.c_ubyte * 4)(0xA5, 0xA5, 0xA5, 0xA5)
        self.map_vector(vector)
        self.assertEqual(self.mincore(address, 0x2001, ctypes.addressof(vector)), 0)
        self.assertEqual(list(vector), [1, 1, 1, 0xA5])

    def test_unaligned_address_and_unwritable_vector_keep_linux_errors(self):
        address = self.address
        vector = (ctypes.c_ubyte * 1)(0xA5)
        self.assertEqual(self.mincore(address + 1, 1, ctypes.addressof(vector)), -22)
        self.assertEqual(self.mincore(address, 0x1000, 0), -14)
        self.assertEqual(vector[0], 0xA5)

    def test_partial_ranges_fail_without_writing_a_prefix(self):
        address = self.address
        vector = (ctypes.c_ubyte * 3)(0xA5, 0xA5, 0xA5)
        self.map_vector(vector)
        self.plan.segments[0].memory_size = 0x2001
        self.plan.segments[1].memory_size = 2
        self.assertEqual(self.mincore(address, 0x2001, ctypes.addressof(vector)), -14)
        self.plan.segments[1].memory_size = 3
        self.assertEqual(self.mincore(address, 0x2001, ctypes.addressof(vector)), -12)
        self.assertEqual(list(vector), [0xA5] * 3)

    def test_zero_length_and_range_overflow(self):
        self.assertEqual(self.mincore(0x400000, 0, 0), 0)
        self.assertEqual(self.mincore(0xFFFFFFFFFFFFF000, 0x1000, 0), -12)


class RustUserFdTableTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.library = rust_harness.load()
        cls.table = (ctypes.c_uint8 * 1024).in_dll(
            cls.library, "kernel_user_fd_xor"
        )
        cls.state = cls.library.kernel_user_fd_state
        cls.state.argtypes = [ctypes.c_uint64]
        cls.state.restype = ctypes.c_uint32
        cls.store = cls.library.kernel_user_fd_store
        cls.store.argtypes = [ctypes.c_uint64, ctypes.c_uint32]
        cls.store.restype = None
        cls.lowest_free = cls.library.kernel_user_fd_lowest_free
        cls.lowest_free.argtypes = [ctypes.c_uint64]
        cls.lowest_free.restype = ctypes.c_uint64
        cls.acquire = cls.library.kernel_user_fd_acquire
        cls.acquire.argtypes = [ctypes.c_uint64, ctypes.c_uint32]
        cls.acquire.restype = None
        cls.release = cls.library.kernel_user_fd_release
        cls.release.argtypes = [ctypes.c_uint64]
        cls.release.restype = None
        cls.pipes = (ctypes.c_uint8 * (8 * 4112)).in_dll(
            cls.library, "kernel_user_pipes"
        )
        cls.eventfds = (ctypes.c_uint8 * (8 * 16)).in_dll(
            cls.library, "kernel_user_eventfds"
        )
        cls.ext4_files = (ctypes.c_uint8 * (8 * 32)).in_dll(
            cls.library, "kernel_user_ext4_files"
        )

    def setUp(self):
        for table in (self.table, self.pipes, self.eventfds, self.ext4_files):
            ctypes.memset(ctypes.addressof(table), 0, ctypes.sizeof(table))

    def test_zero_table_keeps_console_descriptors_open(self):
        self.assertEqual([self.state(fd) for fd in range(4)], [1, 1, 1, 0])
        self.assertEqual(self.lowest_free(0), 3)

    def test_store_round_trips_state_and_console_xor(self):
        self.store(0, 0)
        self.store(1, 0x81)
        self.store(2, 0x80)
        self.store(3, 0x81)
        self.assertEqual([self.state(fd) for fd in range(4)], [0, 0x81, 0x80, 0x81])
        self.assertEqual(self.lowest_free(0), 0)

    def test_lowest_free_honors_start_limit_and_full_table(self):
        for fd in range(3, 1024):
            self.store(fd, 1)
        self.assertEqual(self.lowest_free(0), (1 << 64) - 1)
        self.store(1021, 0)
        self.assertEqual(self.lowest_free(1000), 1021)
        self.assertEqual(self.lowest_free(1024), (1 << 64) - 1)

    def test_out_of_range_reads_and_writes_are_closed_and_ignored(self):
        self.store(1024, 1)
        self.store((1 << 64) - 1, 1)
        self.assertEqual(self.state(1024), 0)
        self.assertEqual(self.state((1 << 64) - 1), 0)
        self.assertEqual(self.lowest_free((1 << 64) - 1), (1 << 64) - 1)


    def test_resource_acquire_release_reclaims_only_last_reference(self):
        ext4_file_fd = 20
        ext4_file_state = 0x08 | 2
        ext4_file_offset = 2 * 32
        self.ext4_files[ext4_file_offset + 12] = 1
        self.store(ext4_file_fd, ext4_file_state)
        self.store(ext4_file_fd + 1, ext4_file_state)
        self.acquire(ext4_file_fd, ext4_file_state)
        self.acquire(ext4_file_fd + 1, ext4_file_state)
        refs = ctypes.c_uint32.from_buffer(
            self.ext4_files, ext4_file_offset + 8
        )
        in_use = ctypes.c_uint32.from_buffer(
            self.ext4_files, ext4_file_offset + 12
        )
        self.assertEqual(refs.value, 2)
        self.release(ext4_file_fd)
        self.assertEqual((refs.value, in_use.value), (1, 1))
        self.release(ext4_file_fd + 1)
        self.assertEqual((refs.value, in_use.value), (0, 0))

        directory_fd = 22
        directory_state = 0x04 | 3
        directory_offset = 3 * 32
        ctypes.c_uint32.from_buffer(
            self.ext4_files, directory_offset + 12
        ).value = 1
        self.store(directory_fd, directory_state)
        self.acquire(directory_fd, directory_state)
        self.release(directory_fd)
        self.assertEqual(ctypes.c_uint32.from_buffer(
            self.ext4_files, directory_offset + 8
        ).value, 0)
        self.assertEqual(ctypes.c_uint32.from_buffer(
            self.ext4_files, directory_offset + 12
        ).value, 0)

        event_fd = 23
        event_state = 0x40 | 5
        event_offset = 5 * 16
        self.eventfds[event_offset + 13] = 1
        self.store(event_fd, event_state)
        self.acquire(event_fd, event_state)
        self.release(event_fd)
        self.assertEqual(ctypes.c_uint32.from_buffer(
            self.eventfds, event_offset + 8
        ).value, 0)
        self.assertEqual(self.eventfds[event_offset + 13], 0)

        pipe_read_fd, pipe_write_fd = 24, 25
        pipe_offset = 6 * 4112
        pipe_state_read, pipe_state_write = 0x10 | 6, 0x20 | 6
        self.pipes[pipe_offset + 4107] = 1
        self.store(pipe_read_fd, pipe_state_read)
        self.store(pipe_write_fd, pipe_state_write)
        self.acquire(pipe_read_fd, pipe_state_read)
        self.acquire(pipe_write_fd, pipe_state_write)
        self.assertEqual(
            (self.pipes[pipe_offset + 4104], self.pipes[pipe_offset + 4105]),
            (1, 1),
        )
        self.release(pipe_read_fd)
        self.assertEqual(
            (self.pipes[pipe_offset + 4104], self.pipes[pipe_offset + 4105],
             self.pipes[pipe_offset + 4107]),
            (0, 1, 1),
        )
        self.release(pipe_write_fd)
        self.assertEqual(
            (self.pipes[pipe_offset + 4104], self.pipes[pipe_offset + 4105],
             self.pipes[pipe_offset + 4107]),
            (0, 0, 0),
        )

class RustScriptParserTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.library = rust_harness.load()
        cls.parse = cls.library.kernel_init_parse_script
        cls.parse.argtypes = [ctypes.c_void_p]
        cls.parse.restype = ctypes.c_uint32
        cls.interpreter = ctypes.c_uint64.in_dll(cls.library, "kernel_init_interp_name")
        cls.argument = ctypes.c_uint64.in_dll(cls.library, "kernel_init_interp_arg")
        cls.script = (ctypes.c_uint8 * LINUX_BINPRM_BUF_SIZE).in_dll(
            cls.library, "kernel_init_script"
        )

    def run_parser(self, data: bytes):
        file_buffer = ctypes.create_string_buffer(data, len(data) + 1)
        row = (ctypes.c_uint8 * 40)()
        ctypes.c_uint32.from_buffer(row, 20).value = len(data)
        ctypes.c_uint64.from_buffer(row, 32).value = ctypes.addressof(file_buffer)
        status = self.parse(ctypes.addressof(row))
        name = ctypes.string_at(self.interpreter.value) if self.interpreter.value else None
        argument = ctypes.string_at(self.argument.value) if self.argument.value else None
        return status, name, argument

    def test_names_and_arguments(self):
        longest = b"a" * (LINUX_BINPRM_BUF_SIZE - 3)
        for data, name, argument in (
            # Not a script.
            (b"", None, None), (b"#", None, None), (b"# !/bin/sh\n", None, None),
            (b"\x7fELF\x02\x01\x01\x03", None, None),
            (b"#!/bin/sh\necho hi\n", b"/bin/sh", None),
            (b"#! /bin/sh -e \n", b"/bin/sh", b"-e"),
            (b"#!\t/bin/sh\t-x\t\n", b"/bin/sh", b"-x"),
            (b"#!/usr/bin/env  python3  -u\n", b"/usr/bin/env", b"python3  -u"),
            (b"#!/bin/sh\r\n", b"/bin/sh\r", None),
            (b"#!/bin/sh", b"/bin/sh", None),
            (b"#!/bin/sh -x", b"/bin/sh", b"-x"),
            (b"#!/bin/sh ", b"/bin/sh", b""),
            (b"#!/bin/sh\0junk\n", b"/bin/sh", None),
            (b"#!", b"", None),
            (b"#!" + longest + b" ", longest, None),
            # The buffer ends inside the argument.
            (b"#!/bin/sh " + b"a" * 300 + b"\n", b"/bin/sh", b"a" * 245),
        ):
            with self.subTest(data=data[:32]):
                self.assertEqual(self.run_parser(data), (0, name, argument))
        for data in (b"#!\n", b"#!   \n", b"#!\t \t\n", b"#!" + b" " * 254, b"#!" + b"a" * 254):
            with self.subTest(data=data[:32]):
                self.assertEqual(self.run_parser(data), (ENOEXEC, None, None))

    def test_script_bss_buffer_is_zero_padded_and_nul_terminated(self):
        data = b"#! /bin/sh -e \n"
        status, name, argument = self.run_parser(data)
        self.assertEqual((status, name, argument), (0, b"/bin/sh", b"-e"))
        buffer = bytes(self.script)
        self.assertEqual(buffer[:len(data)], b"#! /bin/sh\0-e\0\n")
        self.assertTrue(all(byte == 0 for byte in buffer[len(data):]))


class RustUserProcessResetTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.library = rust_harness.load()
        cls.reset = cls.library.kernel_user_process_reset
        cls.reset.argtypes = []
        cls.reset.restype = None
        cls.state_block = (ctypes.c_uint8 * 512).in_dll(
            cls.library, "kernel_user_process_state_host"
        )
        cls.fd_table = (ctypes.c_uint8 * 1024).in_dll(
            cls.library, "kernel_user_fd_xor"
        )
        cls.pipes = (ctypes.c_uint8 * (8 * 4112)).in_dll(
            cls.library, "kernel_user_pipes"
        )
        cls.eventfds = (ctypes.c_uint8 * (8 * 16)).in_dll(
            cls.library, "kernel_user_eventfds"
        )
        cls.ext4_files = (ctypes.c_uint8 * (8 * 32)).in_dll(
            cls.library, "kernel_user_ext4_files"
        )
        cls.fd_state = cls.library.kernel_user_fd_state
        cls.fd_state.argtypes = [ctypes.c_uint64]
        cls.fd_state.restype = ctypes.c_uint32
        cls.fd_store = cls.library.kernel_user_fd_store
        cls.fd_store.argtypes = [ctypes.c_uint64, ctypes.c_uint32]
        cls.fd_store.restype = None
        cls.fd_acquire = cls.library.kernel_user_fd_acquire
        cls.fd_acquire.argtypes = [ctypes.c_uint64, ctypes.c_uint32]
        cls.fd_acquire.restype = None
        cls.exit_status = ctypes.c_uint64.in_dll(cls.library, "kernel_user_exit_status")
        cls.exit_count = ctypes.c_uint64.in_dll(cls.library, "kernel_user_exit_count")
        cls.write_count = ctypes.c_uint64.in_dll(cls.library, "kernel_user_write_count")

    def setUp(self):
        for table in (
            self.state_block, self.fd_table, self.pipes, self.eventfds, self.ext4_files
        ):
            ctypes.memset(ctypes.addressof(table), 0, ctypes.sizeof(table))
        self.exit_status.value = 0
        self.exit_count.value = 0
        self.write_count.value = 0

    def test_reset_releases_descriptors_and_restores_fresh_process_defaults(self):
        ctypes.memset(ctypes.addressof(self.state_block), 0xA5, ctypes.sizeof(self.state_block))
        self.fd_store(40, 0x81)  # Non-resource descriptor state.
        ext4_fd = 41
        ext4_state = 0x08 | 2
        ext4_offset = 2 * 32
        ctypes.c_uint32.from_buffer(self.ext4_files, ext4_offset + 12).value = 1
        self.fd_store(ext4_fd, ext4_state)
        self.fd_acquire(ext4_fd, ext4_state)
        refs = ctypes.c_uint32.from_buffer(self.ext4_files, ext4_offset + 8)
        in_use = ctypes.c_uint32.from_buffer(self.ext4_files, ext4_offset + 12)
        self.assertEqual((refs.value, in_use.value), (1, 1))

        self.exit_status.value = 42
        self.exit_count.value = 1
        self.write_count.value = 2
        self.reset()

        self.assertEqual([self.fd_state(fd) for fd in range(4)], [1, 1, 1, 0])
        self.assertEqual(self.fd_state(40), 0)
        self.assertEqual(self.fd_state(ext4_fd), 0)
        self.assertEqual((refs.value, in_use.value), (0, 0))
        self.assertFalse(any(self.state_block))
        self.assertEqual(
            (self.exit_status.value, self.exit_count.value, self.write_count.value),
            (0, 0, 0),
        )

class RustExt4PinnedDirectoryValidatorTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.library = rust_harness.load()
        cls.validate = cls.library.ext4_validate_fd_directory
        cls.validate.argtypes = [ctypes.c_uint64, ctypes.c_void_p]
        cls.validate.restype = ctypes.c_uint32
        cls.block_size = ctypes.c_uint32.in_dll(cls.library, "ext4_block_size")
        cls.inode_count = ctypes.c_uint32.in_dll(cls.library, "ext4_inode_count")
        cls.has_filetype = ctypes.c_uint32.in_dll(
            cls.library, "ext4_dirent_has_filetype"
        )

    @staticmethod
    def _record(inode: int, rec_len: int, name: bytes, file_type: int) -> bytes:
        return struct.pack("<IHBB", inode, rec_len, len(name), file_type) + name + bytes(
            rec_len - 8 - len(name)
        )

    def setUp(self):
        self.block_size.value = 1024
        self.inode_count.value = 42
        self.has_filetype.value = 1

    def _validate_block(self, block: bytes, cookie: int) -> int:
        storage = ctypes.create_string_buffer(block, len(block))
        row = ctypes.create_string_buffer(40)
        ctypes.c_uint32.from_buffer(row, 20).value = len(block)
        ctypes.c_uint64.from_buffer(row, 32).value = ctypes.addressof(storage)
        return self.validate(cookie, ctypes.addressof(row))

    def test_uses_the_pinned_row_and_current_ext4_geometry(self):
        block = b"".join((
            self._record(42, 1012, b"x", 0),
            self._record(0, 12, b"", 0xDE),
        ))
        for cookie in (0, 1012, 1024):
            with self.subTest(cookie=cookie):
                self.assertEqual(self._validate_block(block, cookie), 0)
        self.assertEqual(self._validate_block(block, 1), 2)

    def test_bad_geometry_and_bad_directory_data_are_rejected(self):
        block = b"".join((
            self._record(42, 1012, b"x", 0),
            self._record(0, 12, b"", 0xDE),
        ))
        self.inode_count.value = 41
        self.assertEqual(self._validate_block(block, 0), 1)
        self.inode_count.value = 42
        self.block_size.value = 512
        self.assertEqual(self._validate_block(block, 0), 1)
        self.block_size.value = 1024
        malformed = struct.pack("<IHBB", 4, 0, 1, 1) + b"x" + bytes(1013)
        self.assertEqual(self._validate_block(malformed, 0), 1)

class RustExt4AutomaticTimestampTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.library = rust_harness.load()
        cls.namespace_size = 56 + 512 * (64 + 48)
        cls.namespace = (ctypes.c_uint8 * cls.namespace_size).in_dll(
            cls.library, "ext4_namespace"
        )
        cls.dirty_rows = (ctypes.c_uint8 * 512).in_dll(
            cls.library, "ext4_snapshot_dirty_rows"
        )
        cls.snapshot_dirty = ctypes.c_uint8.in_dll(
            cls.library, "kernel_user_snapshot_dirty"
        )
        cls.tsc_hz = ctypes.c_uint64.in_dll(cls.library, "kernel_tsc_hz")
        cls.tsc_base = ctypes.c_uint64.in_dll(cls.library, "kernel_tsc_base")
        cls.boot_epoch = ctypes.c_uint64.in_dll(
            cls.library, "kernel_boot_epoch_seconds"
        )
        for name in (
            "ext4_snapshot_touch_ctime",
            "ext4_snapshot_touch_data_times",
            "ext4_snapshot_touch_new_times",
            "ext4_snapshot_touch_atime",
        ):
            function = getattr(cls.library, name)
            function.argtypes = [ctypes.c_void_p]
            function.restype = None
            setattr(cls, name, function)

    def setUp(self):
        ctypes.memset(ctypes.addressof(self.namespace), 0, self.namespace_size)
        ctypes.memset(ctypes.addressof(self.dirty_rows), 0, 128)
        self.snapshot_dirty.value = 2
        self.boot_epoch.value = 1_700_000_000
        self.tsc_base.value = 0
        self.tsc_hz.value = 1_000_000_000
        self.row = ctypes.addressof(self.namespace) + 56
        self.times = self.row + 512 * 64
        self.original = (11, 12, 21, 22, 31, 32)
        ctypes.memmove(self.times, struct.pack("<QQQQQQ", *self.original), 48)

    def read_times(self):
        return struct.unpack("<QQQQQQ", ctypes.string_at(self.times, 48))

    def assert_sample(self, seconds, nanoseconds):
        self.assertGreaterEqual(seconds, self.boot_epoch.value)
        self.assertLess(nanoseconds, 1_000_000_000)

    def test_ctime_only_updates_change_time_and_marks_the_metadata(self):
        self.ext4_snapshot_touch_ctime(self.row)
        atime_s, atime_ns, mtime_s, mtime_ns, ctime_s, ctime_ns = self.read_times()
        self.assertEqual((atime_s, atime_ns, mtime_s, mtime_ns), self.original[:4])
        self.assert_sample(ctime_s, ctime_ns)
        self.assertEqual(self.dirty_rows[0], 2)

    def test_data_changes_update_mtime_and_ctime_and_mark_the_metadata(self):
        self.ext4_snapshot_touch_data_times(self.row)
        atime_s, atime_ns, mtime_s, mtime_ns, ctime_s, ctime_ns = self.read_times()
        self.assertEqual((atime_s, atime_ns), self.original[:2])
        self.assert_sample(mtime_s, mtime_ns)
        self.assert_sample(ctime_s, ctime_ns)
        self.assertEqual(self.dirty_rows[0], 2)

    def test_new_rows_receive_all_three_times(self):
        self.ext4_snapshot_touch_new_times(self.row)
        values = self.read_times()
        for index in (0, 2, 4):
            self.assert_sample(values[index], values[index + 1])
        self.assertEqual(self.dirty_rows[0], 2)

    def test_access_only_updates_atime_without_dirtying_snapshot(self):
        self.ext4_snapshot_touch_atime(self.row)
        atime_s, atime_ns, mtime_s, mtime_ns, ctime_s, ctime_ns = self.read_times()
        self.assert_sample(atime_s, atime_ns)
        self.assertEqual((mtime_s, mtime_ns, ctime_s, ctime_ns), self.original[2:])
        self.assertEqual(self.dirty_rows[0], 0)

    def test_unavailable_clock_and_invalid_row_leave_state_unchanged(self):
        self.tsc_hz.value = 0
        before = self.read_times()
        self.ext4_snapshot_touch_new_times(self.row)
        self.assertEqual(self.read_times(), before)
        self.assertEqual(self.dirty_rows[0], 0)
        self.tsc_hz.value = 1_000_000_000
        self.ext4_snapshot_touch_ctime(self.row + 1)
        self.assertEqual(self.read_times(), before)
        self.assertEqual(self.dirty_rows[0], 0)


class Ext4NodePermissionRustTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.library = rust_harness.load()
        cls.native = cls.library.ext4_node_permission
        cls.native.argtypes = [ctypes.c_void_p, ctypes.c_uint32, ctypes.c_uint32]
        cls.native.restype = ctypes.c_int64
        cls.mutation = cls.library.ext4_mutation_permission
        cls.mutation.argtypes = [ctypes.c_void_p, ctypes.c_void_p]
        cls.mutation.restype = ctypes.c_int64
        cls.user_ids = (ctypes.c_uint32 * 6).in_dll(cls.library, "kernel_user_ids")
        cls.group_count = ctypes.c_uint32.in_dll(cls.library, "kernel_user_group_count")
        cls.groups = (ctypes.c_uint32 * 32).in_dll(cls.library, "kernel_user_groups")
        cls.fsids = (ctypes.c_uint32 * 2).in_dll(cls.library, "kernel_user_fsids")
        cls.effective_caps = ctypes.c_uint64.in_dll(
            cls.library, "kernel_user_test_effective_caps"
        )
        cls.permitted_caps = ctypes.c_uint64.in_dll(
            cls.library, "kernel_user_test_permitted_caps"
        )

    def setUp(self):
        for index in range(6):
            self.user_ids[index] = 0
        for index in range(32):
            self.groups[index] = 0
        self.group_count.value = 0
        self.fsids[0] = 0
        self.fsids[1] = 0
        self.effective_caps.value = 0
        self.permitted_caps.value = 0

    @staticmethod
    def node(mode, uid=0, gid=0, kind=1):
        record = ctypes.create_string_buffer(64)
        struct.pack_into("<IIII", record, 0, 1, mode, uid, gid)
        struct.pack_into("<I", record, 56, kind)
        return record

    def check(self, record, requested, *, real_ids=False):
        return self.native(ctypes.byref(record), requested, int(real_ids))

    def test_null_pointer_and_empty_mask_keep_legacy_results(self):
        self.assertEqual(self.native(None, 1, 0), -5)
        self.assertEqual(self.native(None, 0, 0), -5)
        record = self.node(0)
        self.assertEqual(self.check(record, 0), 0)

    def test_owner_primary_and_supplementary_group_selection(self):
        self.fsids[0], self.fsids[1] = 1000, 2000
        owner = self.node(0o100700, uid=1000, gid=3000)
        self.assertEqual(self.check(owner, 7), 0)

        primary = self.node(0o100040, uid=3000, gid=2000)
        self.assertEqual(self.check(primary, 4), 0)
        self.assertEqual(self.check(primary, 2), -13)

        self.fsids[1] = 2001
        self.groups[0] = 4000
        self.group_count.value = 1
        supplementary = self.node(0o100040, uid=3000, gid=4000)
        self.assertEqual(self.check(supplementary, 4), 0)
        self.assertEqual(self.check(supplementary, 2), -13)

    def test_last_group_requires_a_full_membership_list(self):
        self.fsids[0], self.fsids[1] = 1000, 2000
        row = self.node(0o100040, uid=3000, gid=4000)
        self.groups[31] = 4000
        self.group_count.value = 31
        self.assertEqual(self.check(row, 4), -13)
        self.group_count.value = 32
        self.assertEqual(self.check(row, 4), 0)
        self.fsids[0] = 3000
        self.assertEqual(self.check(row, 4), -13)

    def test_corrupt_supplementary_group_count_is_fail_closed(self):
        self.fsids[0], self.fsids[1] = 1000, 2000
        self.group_count.value = 33
        unrelated = self.node(0o100040, uid=3000, gid=4000)
        self.assertEqual(self.check(unrelated, 4), -5)

        primary = self.node(0o100040, uid=3000, gid=2000)
        self.assertEqual(self.check(primary, 4), 0)
        owner = self.node(0o100700, uid=1000, gid=4000)
        self.assertEqual(self.check(owner, 7), 0)

    def test_dac_override_directory_and_executable_file_rules(self):
        self.fsids[0], self.fsids[1] = 1000, 2000
        self.effective_caps.value = 1 << 1
        file_without_exec = self.node(0o100600, uid=3000, gid=4000)
        self.assertEqual(self.check(file_without_exec, 2), 0)
        self.assertEqual(self.check(file_without_exec, 1), -13)

        file_with_exec = self.node(0o100601, uid=3000, gid=4000)
        self.assertEqual(self.check(file_with_exec, 1), 0)
        directory = self.node(0o040000, uid=3000, gid=4000, kind=2)
        self.assertEqual(self.check(directory, 3), 0)

    def test_dac_read_search_only_bypasses_read_and_directory_search(self):
        self.fsids[0], self.fsids[1] = 1000, 2000
        self.effective_caps.value = 1 << 2
        file = self.node(0o100000, uid=3000, gid=4000)
        self.assertEqual(self.check(file, 4), 0)
        self.assertEqual(self.check(file, 5), -13)

        directory = self.node(0o040000, uid=3000, gid=4000, kind=2)
        self.assertEqual(self.check(directory, 5), 0)
        self.assertEqual(self.check(directory, 6), -13)

    def test_sticky_directory_mutation_authorization_and_parent_permissions(self):
        self.fsids[0], self.fsids[1] = 3000, 4000
        parent = self.node(0o041777, uid=1000, gid=2000, kind=2)
        victim = self.node(0o100600, uid=2000, gid=2000)
        call = lambda victim_node: self.mutation(
            ctypes.byref(parent),
            None if victim_node is None else ctypes.byref(victim_node),
        )
        self.assertEqual(call(victim), -1)
        self.assertEqual(call(None), 0)

        self.fsids[0] = 1000
        self.assertEqual(call(victim), 0)
        self.fsids[0] = 2000
        self.assertEqual(call(victim), 0)

        self.fsids[0] = 3000
        self.effective_caps.value = 1 << 3
        self.assertEqual(call(victim), 0)

        self.effective_caps.value = 1 << 3
        denied_parent = self.node(0o040555, uid=1000, gid=2000, kind=2)
        self.assertEqual(
            self.mutation(ctypes.byref(denied_parent), ctypes.byref(victim)),
            -13,
        )
        self.assertEqual(self.mutation(None, ctypes.byref(victim)), -5)

    def test_real_ids_and_permitted_capabilities_are_used_only_when_requested(self):
        self.fsids[0], self.fsids[1] = 1000, 2000
        self.user_ids[0], self.user_ids[3] = 2000, 3000
        owner = self.node(0o100400, uid=1000, gid=2000)
        self.assertEqual(self.check(owner, 4), 0)
        self.assertEqual(self.check(owner, 4, real_ids=True), -13)

        real_group = self.node(0o100040, uid=3000, gid=3000)
        self.assertEqual(self.check(real_group, 4, real_ids=True), 0)

        self.user_ids[0] = 0
        mismatch = self.node(0o100000, uid=3000, gid=4000)
        self.effective_caps.value = 1 << 1
        self.permitted_caps.value = 0
        self.assertEqual(self.check(mismatch, 2, real_ids=True), -13)
        self.permitted_caps.value = 1 << 1
        self.assertEqual(self.check(mismatch, 2, real_ids=True), 0)

class _RustDispatchCase(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.library = rust_harness.load()
        cls.dispatch = cls.library.kernel_user_dispatch
        cls.dispatch.argtypes = [ctypes.POINTER(_SyscallFrame)]
        cls.dispatch.restype = ctypes.c_uint32

    def syscall(self, nr, a=0, b=0, c=0, d=0, e=0, f=0):
        frame = _SyscallFrame(rax=nr, rdi=a, rsi=b, rdx=c, r10=d, r8=e, r9=f,
                              rcx=0xAAAA, rip=0x123456, rsp=0xABCDEF, cs=0x23)
        before = bytes(frame)
        self.assertEqual(self.dispatch(frame), 1, nr)
        result = ctypes.c_int64(frame.rax).value
        frame.rax = nr
        self.assertEqual(bytes(frame), before)
        return result


class RustTaskDispatchTests(_RustDispatchCase):
    def test_unknown_number_reports_enosys_and_changes_only_rax(self):
        for number in (0xFFFFFFFFFFFFFFFF, (1 << 32) | 39, 1000):
            self.assertEqual(self.syscall(number, *range(1, 7)), -38)

    def test_identity_and_leader_error_precedence(self):
        for nr, expected in ((39, 1), (186, 1), (110, 0), (111, 1), (112, -1)):
            self.assertEqual(self.syscall(nr, 27), expected)
        for nr in (121, 124):
            for pid in (0, 1, (1 << 32) | 1):
                self.assertEqual(self.syscall(nr, pid), 1)
            self.assertEqual(self.syscall(nr, -1), -3)
        self.assertEqual(self.syscall(109, 27, 0x80000000), -22)
        self.assertEqual(self.syscall(109, 27, 1), -3)
        self.assertEqual(self.syscall(109, 1 << 32, 1), -1)
        self.assertEqual(self.syscall(109, 1, 0), -1)

    def test_scheduler_outputs_and_argument_order(self):
        mask = ctypes.c_uint64(0)
        addr = ctypes.addressof(mask)
        _install_user_plan(self, (addr, 8, 6))
        self.assertEqual(self.syscall(24), 0)
        self.assertEqual(self.syscall(146, 1), 99)
        self.assertEqual(self.syscall(147, 1), 1)
        self.assertEqual(self.syscall(148, 0, addr), -14)
        self.assertEqual(self.syscall(204, 0, 8, addr), 8)
        self.assertEqual(mask.value, 1)
        self.assertEqual(self.syscall(203, 1, 8, addr), 0)
        self.assertEqual(self.syscall(202, addr, 0, 1), -110)
        self.assertEqual(self.syscall(202, addr, 0, 2), -11)
        self.assertEqual(self.syscall(309, addr, addr + 8), -14)
        self.assertEqual(mask.value, 0)
        self.assertEqual(self.syscall(98, 0, addr), -14)
        self.assertEqual(self.syscall(36, 0, addr), -14)

    def test_thread_state_and_fourth_argument(self):
        self.library.kernel_user_rseq_reset()
        self.addCleanup(self.library.kernel_user_rseq_reset)
        area = (ctypes.c_uint8 * 64)(*[0xA5] * 64)
        addr = (ctypes.addressof(area) + 31) & ~31
        _install_user_plan(self, (addr, 32, 6))
        self.library.kernel_user_personality_reset()
        self.addCleanup(self.library.kernel_user_personality_reset)
        self.assertEqual(self.syscall(135, 0x80000000), 0)
        self.assertEqual(self.syscall(135, -1), 0x80000000)
        self.assertEqual(self.syscall(218, 0), 1)
        self.assertEqual(self.syscall(273, addr, 16), -22)
        self.assertEqual(self.syscall(274, 2, addr, addr + 8), -3)
        self.assertEqual(self.syscall(334, addr, 32, 0, 0x1234), 0)
        self.assertEqual(ctypes.string_at(addr, 9), bytes(8) + b"\xa5")
        self.assertEqual(self.syscall(334, addr, 32, 1, 0x5678), -1)
        self.assertEqual(self.syscall(334, addr, 32, 1, 0x1234), 0)


class RustUnavailableFacilityTests(_RustDispatchCase):
    """Argument checks of calls whose facility does not exist yet."""
    CLOSED = 900

    def setUp(self):
        table = (ctypes.c_uint8 * 1024).in_dll(self.library, "kernel_user_fd_xor")
        self.caps = ctypes.c_uint64.in_dll(self.library, "kernel_user_test_effective_caps")
        saved, caps = bytes(table), self.caps.value
        self.addCleanup(ctypes.memmove, ctypes.addressof(table), saved, len(saved))
        self.addCleanup(setattr, self.caps, "value", caps)
        ctypes.memset(ctypes.addressof(table), 0, len(saved))  # 0-2 are the console
        self.caps.value = 0
        # The first page is writable, the second only readable.
        self.memory = (ctypes.c_uint8 * 8192)(*[0xA5] * 8192)
        self.rw = ctypes.addressof(self.memory)
        self.ro = self.rw + 4096
        self.bad = self.ro + 4096
        _install_user_plan(self, (self.rw, 4096, 6), (self.ro, 4096, 4))

    def put(self, offset, data):
        ctypes.memmove(self.rw + offset, data, len(data))
        return self.rw + offset

    def expect(self, *rows):
        for expected, nr, *args in rows:
            with self.subTest(nr=nr, args=args):
                self.assertEqual(self.syscall(nr, *args), expected)

    def test_calls_without_a_facility_report_it_after_no_checks(self):
        self.expect(*((-95, nr, self.bad) for nr in (444, 445, 446, 453)))
        self.expect(*((-22, nr, 1, 2, 3) for nr in
                      (30, 31, 65, 66, 67, 69, 70, 71, 136, 216, 220)))
        self.expect(*((-9, nr) for nr in (242, 243, 244, 245)))
        self.expect((-11, 57), (-11, 58))

    def test_path_calls_scan_the_name_after_their_flags(self):
        name = self.put(0, b"missing\0")
        self.expect(
            (-2, 134, name), (-14, 134, self.bad), (-36, 134, self.rw + 8),
            (-36, 134, self.ro), (-14, 134, self.ro + 1),  # no NUL in PATH_MAX, or before the end
            (-2, 241, name), (-2, 240, name), (-28, 240, self.bad, 0x40),
            (-2, 303, 0, name, 0, 0, 0x1400), (-22, 303, 0, name, 0, 0, 1),
            (-22, 179, 3, name), (-2, 179, 0, name), (0, 179, 0x80000100, 0),
            (-14, 179, 0x80000200, self.bad),
            (0, 139, 3), (-22, 139, 2), (-22, 139, 1, name), (-14, 139, 1, self.bad),
            (-22, 442, 0, name, 1, self.rw, 32), (-22, 442, 0, name, 0, self.rw, 31),
            (-7, 442, 0, name, 0, self.bad, 4097), (-14, 442, 0, name, 0, self.bad, 32),
            (-2, 442, 0, name, 0x9900, self.rw, 32),
        )

    def test_mknod_checks_the_type_before_the_path(self):
        name = self.put(0, b"node\0")
        for kind in (0, 0o010000, 0o020000, 0o060000, 0o100000, 0o140000):
            self.expect((-2, 133, name, kind | 0o644), (-2, 259, -100, name, kind))
        self.expect((-1, 133, self.bad, 0o040000), (-22, 259, 0, self.bad, 0o030000),
                    (-14, 133, self.bad, 0o100000))

    def test_module_and_kexec_privilege_comes_first(self):
        self.expect(*((-1, nr, self.bad, 99, 99, 0, 99) for nr in (175, 176, 313, 246, 320)))
        self.caps.value = 1 << 16
        self.expect((-8, 175, self.bad, 63), (-14, 175, self.bad, 64), (-8, 175, self.rw, 64),
                    (-22, 313, self.CLOSED, 0, 8), (-9, 313, self.CLOSED), (-22, 313, 1, 0, 7),
                    (-14, 176, self.bad), (-2, 176, self.rw))
        self.caps.value = 1 << 22
        self.expect((-22, 246, 0, 17), (-95, 246, 0, 16), (-22, 320, 1, 0, 0, 0, 0x20),
                    (-9, 320, self.CLOSED), (-95, 320, 1, 0, 0, 0, 0x1F))

    def test_other_privileged_calls(self):
        self.expect((-22, 323, 2), (-1, 323, 0x80800), (-38, 323, 0x80801),
                    (-1, 321, 0, self.bad, 5000), (-1, 304, self.CLOSED), (-1, 300, -1))
        self.caps.value = 1 << 19
        self.expect((-38, 323, 0))
        for bit in (21, 39):
            self.caps.value = 1 << bit
            self.expect((-7, 321, 0, self.bad, 4097), (-14, 321, 0, self.bad, 8),
                        (-38, 321, 0, self.ro, 4096))
        self.caps.value = 1 << 21
        self.expect((-22, 300, 0x4000), (-38, 300, 0x3FFF))
        self.caps.value = 1 << 2
        self.expect((-9, 304, self.CLOSED, self.bad), (-14, 304, 1, self.bad),
                    (-116, 304, 1, self.ro))

    def test_kcmp_compares_only_descriptors(self):
        self.library.kernel_user_fd_store(ctypes.c_uint64(5), ctypes.c_uint32(0x40))
        self.library.kernel_user_fd_store(ctypes.c_uint64(6), ctypes.c_uint32(0xC0))
        self.expect((-3, 312, 2, 1, 9), (-3, 312, 0, 2), (-22, 312, 0, 1, 7),
                    *((0, 312, 1, 0, kind) for kind in range(1, 7)),
                    (-9, 312, 0, 0, 0, self.CLOSED, 1), (-9, 312, 0, 0, 0, 1, self.CLOSED),
                    (0, 312, 0, 0, 0, 0, 2), (0, 312, 0, 0, 0, 5, 6),
                    (1, 312, 0, 0, 0, 1, 5), (2, 312, 0, 0, 0, 5, 1))

    def test_mseal_rounds_and_requires_a_complete_mapping(self):
        page = 0x40000000
        _install_user_plan(self, (page, 0x2000, 4))
        self.expect((-22, 462, page, 1, 1), (-22, 462, page + 1, 1), (-22, 462, page, -1),
                    (-22, 462, -4096, 4096), (0, 462, 0, 0), (0, 462, page, 0x1001),
                    (-12, 462, page, 0x2001))

    def test_futex2_wake_and_requeue(self):
        self.expect((0, 454, self.bad & ~3, 1, 1, 0x82), (-22, 454, self.rw + 1, 1, 1, 2),
                    (-22, 454, self.rw, 1 << 32, 1, 2), (-22, 454, self.rw, 1, 1, 3),
                    (-22, 454, self.rw, 1, 1, (1 << 32) | 2))
        entry = lambda address=8, flags=2, zero=0: struct.pack("<QQII", 0, address, flags, zero)
        self.put(0, entry() + entry(flags=0x82))
        self.expect((0, 456, self.rw), (-22, 456, self.bad, 1), (-14, 456, self.bad - 47))
        for bad in (entry(address=6), entry(flags=1), entry(zero=1)):
            for pair in (bad + entry(), entry() + bad):
                self.put(0, pair)
                self.expect((-22, 456, self.rw))

    def test_mount_queries_validate_the_request_size(self):
        self.put(0, struct.pack("<I", 24))
        self.put(64, struct.pack("<I", 23))
        self.expect((-22, 457, self.bad, 0, 0, 1), (-22, 458, self.bad, 0, 0, 2))
        for nr in (457, 458):
            self.expect((-2, nr, self.rw), (-22, nr, self.rw + 64), (-14, nr, self.bad - 23))
        self.expect((-2, 458, self.rw, 0, 0, 1))

    def test_outputs_are_complete_or_untouched(self):
        self.expect((-14, 451, self.CLOSED, self.bad, self.rw, 1),
                    (-22, 451, self.CLOSED, self.ro, self.rw, 1),
                    (-9, 451, self.CLOSED, self.ro, self.rw), (-14, 451, 1, self.ro, self.ro - 39),
                    (-22, 459, 0, 0, self.rw, 2), (-14, 459, 0, 0, self.ro),
                    (-22, 461, 0, self.rw, 1), (-14, 461, 0, self.ro))
        self.assertEqual(bytes(self.memory), b"\xa5" * 8192)
        self.expect((0, 451, 1, self.ro, self.rw + 1), (0, 459, 0, 0, self.rw + 65, 1),
                    (0, 461, 0, self.rw + 81))
        zeros = {*range(1, 41), *range(65, 69), *range(81, 85)}
        self.assertEqual([i for i, byte in enumerate(self.memory) if byte == 0], sorted(zeros))

    def test_descriptor_calls_reject_closed_descriptors(self):
        sockets = (*range(42, 53), 54, 55, 288, 299, 307)
        for number, error in ((*((nr, -88) for nr in sockets),
                               (426, -95), (427, -95), (255, -22), (301, -22))):
            self.expect((-9, number, self.CLOSED), (error, number, 1))
        self.expect((-22, 326, self.CLOSED, 0, 1, 0, 0, 1), (-9, 326, self.CLOSED, 0, 1),
                    (-9, 326, 1, 0, self.CLOSED), (-18, 326, 1, 0, 2),
                    (-22, 254, self.CLOSED, 0, 0x1000), (-9, 254, self.CLOSED, 0, 1),
                    (-22, 254, 1, 0, 1), (-9, 72, self.CLOSED, 99), (-22, 72, 1, 99),
                    (-22, 440, 1, self.bad, 1, 0, 1), (-22, 440, 1, self.bad, 1025),
                    (-14, 440, 1, self.bad, 1), (-9, 440, 1, self.bad, 0),
                    (-9, 440, 1, self.rw, 256),
                    (-22, 298, self.bad, 0, 0, 0, 16), (-14, 298, self.bad), (-2, 298, self.ro))

    def test_epoll_and_inotify_arguments(self):
        self.expect((-22, 213, 0), (-22, 213, 0x80000000), (3, 213, 1), (0, 3, 3),
                    (-22, 291, 1), (3, 291, 0x80000), (0, 3, 3), (-22, 294, 1), (3, 294, 0x80800),
                    (-14, 254, 3, 0, 1), (-22, 255, 3, 1), (-11, 0, 3, self.rw, 64), (0, 3, 3),
                    (3, 253), (0, 3, 3),
                    (-9, 233, self.CLOSED, 2, 1), (-9, 233, 1, 2, self.CLOSED), (-22, 233, 1, 2, 2),
                    (-14, 233, 1, 1, 2, self.bad))
        # Unix sockets
        self.expect((-93, 41, 1, 1, 2), (-94, 41, 1, 6), (3, 41, 1, 0x80801), (-22, 0, 3, self.rw, 8),
                    (-107, 1, 3, self.ro, 8), (-14, 1, 3, self.bad, 8), (-22, 50, 3, 1),
                    (-107, 48, 3, 1), (-14, 49, 3, self.bad, 8), (-22, 55, 3, 1, 3, self.rw, self.ro),
                    (-14, 53, 1, 1, 0, self.bad), (0, 3, 3))
        # timerfd and signalfd
        self.expect((-22, 283, 2, 0), (-22, 283, 1, 1), (3, 283, 1, 0x80800),
                    (-14, 286, 3, 0, self.bad), (-14, 287, 3, self.bad), (-22, 0, 3, 0, 7),
                    (-11, 0, 3, self.bad, 8), (-22, 1, 3, 0, 8), (0, 3, 3), (-9, 287, self.CLOSED, 0),
                    (-22, 287, 1, 0), (-22, 282, 1, 0, 4), (-14, 282, 1, self.bad, 8))
        for nr in (232, 281, 441):
            self.expect((-22, nr, self.CLOSED, 0, 0), (-22, nr, self.CLOSED, 0, -1),
                        (-22, nr, self.CLOSED, 0, 0x7FFFFFFF // 12 + 1),
                        (-9, nr, self.CLOSED, 0, 0x7FFFFFFF // 12), (-22, nr, 1, 0, 1))

    def test_socket_and_ipc_creation(self):
        for nr in (41, 53):
            # IPv6 does not exist.
            self.expect(*((-97, nr, 10, kind | 0x80800) for kind in (1, 2, 3, 5, 6)),
                        *((-22, nr, 2, kind) for kind in (0, 4, 7, 15, 0x11)))
        # IPv4 has single sockets, for UDP and TCP.
        self.expect(*((-94, 41, 2, kind | 0x80800) for kind in (3, 5, 6)), (-93, 41, 2, 2, 6),
                    (-93, 41, 2, 1, 17), (3, 41, 2, 0x80802), (4, 41, 2, 2, 17), (5, 41, 2, 1),
                    (6, 41, 2, 0x80801, 6), (-95, 53, 2, 2))
        self.expect((-28, 29, 0), (-28, 29, 5, 1, 0x200), (-2, 29, 5, 1),
                    (-22, 64, 0, 32001), (-28, 64, 0, 32000), (-2, 64, 5, 1),
                    (-28, 68, 5, 0x200), (-2, 68, 5, 0, 0x200))

    def test_keys_io_uring_and_clone(self):
        self.expect((-7, 248, self.bad, 0, 0, 0x100000), (-14, 248, self.rw, 0, self.bad, 1),
                    (-14, 248, self.bad), (-38, 248, self.rw, 0, self.ro, 8),
                    (-14, 249, self.bad), (-38, 249, self.rw), (-95, 250, 33), (-38, 250, 32))
        self.put(8, struct.pack("<I", 0))
        self.expect((-22, 425, 0, self.bad), (-14, 425, 1, self.ro), (-38, 425, 32768, self.rw),
                    (-14, 425, 32769, self.bad), (-22, 425, 32769, self.rw))
        self.put(8, struct.pack("<I", 0x10))
        self.expect((-38, 425, 32769, self.rw))
        self.expect((-22, 56, 0x10000), (-22, 56, 0x800), (-22, 56, 0x20200),
                    (-22, 56, 0x10000200), (-11, 56, 0x10900), (-11, 56, 0x200), (-11, 56, 17),
                    (-22, 435, self.bad, 63), (-7, 435, self.bad, 4097), (-14, 435, self.bad, 64),
                    (-38, 435, self.ro, 4096))

    def test_extended_attributes_by_path_and_descriptor(self):
        name, empty = self.put(0, b"file\0"), self.put(16, b"\0")
        for nr in range(188, 200):
            if nr % 3 == 1:
                self.expect((-9, nr, self.CLOSED), (0 if nr == 196 else -95, nr, 1))
            else:
                self.expect((-2, nr, name), (-14, nr, self.bad))
        for nr in range(463, 467):
            self.expect((-22, nr, 1, name, 1), (-2, nr, 1, name, 0x1100), (-2, nr, 1, empty),
                        (-14, nr, 1, self.bad, 0x1000), (-9, nr, self.CLOSED, empty, 0x1000),
                        (0 if nr == 465 else -95, nr, 1, empty, 0x1000))

    def test_adapters_receive_their_own_arguments(self):
        fds = ctypes.c_uint32 * 2
        self.expect((-22, 293, self.rw, 1), (-14, 22, self.bad, 1), (0, 22, self.rw, 1))
        self.assertEqual(list(fds.from_address(self.rw)), [3, 4])
        self.expect((-22, 290, 0, 2), (5, 284, 7, 2))
        self.put(0, struct.pack("<iHH", 5, 5, 0))
        self.expect((1, 7, self.rw, 1), (-22, 7, self.rw, 1025), (-14, 7, self.ro, 1))
        self.assertEqual(struct.unpack_from("<iHH", self.memory), (5, 5, 5))
        self.expect((-22, 436, 4, 3), (0, 436, 3, 5), (-9, 72, 5, 99))
        self.expect((-22, 172, 4), (-1, 172, 1), (-22, 173, 65536, 1, 1), (0, 173, 0, 1, 0))
        self.expect((-9, 277, self.CLOSED), (-9, 285, self.CLOSED))


class RustTaskIdentityTests(unittest.TestCase):
    class Identity(ctypes.Structure):
        _fields_ = [
            ("pid", ctypes.c_uint32),
            ("tid", ctypes.c_uint32),
            ("ppid", ctypes.c_uint32),
            ("pgid", ctypes.c_uint32),
            ("sid", ctypes.c_uint32),
        ]

    @classmethod
    def setUpClass(cls):
        cls.library = rust_harness.load()
        cls.read_identity = cls.library.kernel_user_task_identity_read
        cls.read_identity.argtypes = [
            ctypes.c_uint32,
            ctypes.c_uint32,
            ctypes.c_uint32,
            ctypes.POINTER(cls.Identity),
        ]
        cls.read_identity.restype = ctypes.c_int64

    def setUp(self):
        self.identity = self.Identity(41, 42, 7, 41, 41)
        self.identity_ptr = ctypes.byref(self.identity)

    def test_reads_each_identity_field(self):
        expected = [(0, 41), (4, 42), (8, 7), (12, 41), (16, 41)]
        for offset, value in expected:
            with self.subTest(offset=offset):
                self.assertEqual(
                    self.read_identity(999, offset, 0, self.identity_ptr), value
                )

    def test_pid_validation_matches_linux_getpgid_and_getsid_rules(self):
        self.assertEqual(self.read_identity(0, 12, 1, self.identity_ptr), 41)
        self.assertEqual(self.read_identity(41, 16, 1, self.identity_ptr), 41)
        self.assertEqual(self.read_identity(99, 12, 1, self.identity_ptr), -3)

    def test_rejects_invalid_field_offsets_and_null_records(self):
        self.assertEqual(self.read_identity(0, 20, 0, self.identity_ptr), -22)
        self.assertEqual(self.read_identity(0, 0, 0, None), -3)


def _install_user_plan(test, *ranges):
    """Expose only the given (address, length, ELF flags) ranges to kernel checks."""
    plan = _UserBreakPlan.in_dll(test.library, "kernel_elf64_test_plan")
    saved = bytes(plan)
    test.addCleanup(ctypes.memmove, ctypes.addressof(plan), saved, len(saved))
    ctypes.memset(ctypes.addressof(plan), 0, len(saved))
    plan.flags = 1
    plan.segment_count = len(ranges)
    for index, (address, length, flags) in enumerate(ranges):
        plan.segments[index].virtual_address = address
        plan.segments[index].memory_size = length
        plan.segments[index].flags = flags
    return plan


class RustSchedRrIntervalTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.library = rust_harness.load()
        cls.validate_pid = cls.library.kernel_user_sched_rr_interval_validate
        cls.validate_pid.argtypes = [ctypes.c_int64]
        cls.validate_pid.restype = ctypes.c_int64
        cls.interval = cls.library.kernel_user_sched_rr_interval
        cls.interval.argtypes = [ctypes.c_int64, ctypes.c_uint64]
        cls.interval.restype = ctypes.c_int64

    def test_current_and_only_existing_task_are_valid(self):
        self.assertEqual(self.validate_pid(0), 0)
        self.assertEqual(self.validate_pid(1), 0)

    def test_negative_pids_are_invalid(self):
        for pid in (-1, -2, -(1 << 63)):
            with self.subTest(pid=pid):
                self.assertEqual(self.validate_pid(pid), -22)

    def test_nonexistent_positive_pids_return_esrch(self):
        for pid in (2, 3, 1 << 31, (1 << 63) - 1):
            with self.subTest(pid=pid):
                self.assertEqual(self.validate_pid(pid), -3)

    def test_current_task_pids_write_the_complete_zero_timespec(self):
        for pid in (0, 1):
            with self.subTest(pid=pid):
                storage = (ctypes.c_ubyte * 18)(*([0xA5] * 18))
                pointer = ctypes.addressof(storage) + 1
                _install_user_plan(self, (pointer, 16, 2))
                self.assertEqual(self.interval(pid, pointer), 0)
                self.assertEqual(storage[0], 0xA5)
                self.assertEqual(bytes(storage)[1:17], bytes(16))
                self.assertEqual(storage[17], 0xA5)

    def test_invalid_pids_are_rejected_before_output_pointer_validation(self):
        self.assertEqual(self.interval(-1, 0), -22)
        self.assertEqual(self.interval(-(1 << 63), 0), -22)
        self.assertEqual(self.interval(2, 0), -3)

    def test_valid_pid_with_null_output_returns_efault(self):
        _install_user_plan(self)
        self.assertEqual(self.interval(0, 0), -14)

    def test_short_or_read_only_output_remains_intact(self):
        storage = (ctypes.c_ubyte * 16)(*([0xA5] * 16))
        pointer = ctypes.addressof(storage)
        for size, flags in ((15, 2), (16, 4)):
            with self.subTest(size=size, flags=flags):
                _install_user_plan(self, (pointer, size, flags))
                self.assertEqual(self.interval(1, pointer), -14)
                self.assertEqual(bytes(storage), bytes([0xA5]) * 16)


class RustIoprioTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.library = rust_harness.load()
        cls.ioprio = cls.library.kernel_user_ioprio_syscall
        cls.ioprio.argtypes = [
            ctypes.c_uint64,
            ctypes.c_uint32,
            ctypes.c_uint32,
            ctypes.c_uint32,
            ctypes.POINTER(ctypes.c_uint32),
        ]
        cls.ioprio.restype = ctypes.c_int64

    def setUp(self):
        self.priority = ctypes.c_uint32(0)
        self.priority_ptr = ctypes.byref(self.priority)

    def call_ioprio(self, operation, which=1, who=0, value=0):
        return self.ioprio(
            operation, which, who, value, self.priority_ptr
        )

    def test_get_and_set_supported_priority_classes(self):
        self.assertEqual(self.call_ioprio(252), 0)
        for value in (0, 2 << 13, (2 << 13) | 7, 3 << 13):
            with self.subTest(value=value):
                self.assertEqual(self.call_ioprio(251, value=value), 0)
                self.assertEqual(self.call_ioprio(252), value)
                self.assertEqual(self.priority.value, value)

    def test_rejects_real_time_and_malformed_priority_values(self):
        for value, error in (
            (1 << 13, -1),
            (4 << 13, -22),
            ((2 << 13) | 8, -22),
            (1, -22),
            ((3 << 13) | 1, -22),
        ):
            with self.subTest(value=value):
                before = self.priority.value
                self.assertEqual(self.call_ioprio(251, value=value), error)
                self.assertEqual(self.priority.value, before)

    def test_validates_selector_and_operation(self):
        self.assertEqual(self.call_ioprio(252, which=0), -22)
        self.assertEqual(self.call_ioprio(252, which=4), -22)
        self.assertEqual(self.call_ioprio(252, which=1, who=2), -3)
        self.assertEqual(self.call_ioprio(252, which=3, who=1), -3)
        self.assertEqual(self.call_ioprio(999), -22)
        self.assertEqual(self.ioprio(252, 1, 0, 0, None), -22)


class RustUmaskTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.library = rust_harness.load()
        cls.update_umask = cls.library.kernel_user_umask_update
        cls.update_umask.argtypes = [ctypes.c_uint32, ctypes.c_uint32]
        cls.update_umask.restype = ctypes.c_uint64

    def test_zero_filled_storage_has_linux_default_umask(self):
        result = self.update_umask(0, 0)
        self.assertEqual(result >> 32, 0o022)
        self.assertEqual(result & 0xffffffff, 0o022)

    def test_updates_return_previous_mask_and_store_masked_value(self):
        result = self.update_umask(0o077, 0)
        self.assertEqual(result >> 32, 0o022)
        self.assertEqual(result & 0xffffffff, 0o077 ^ 0o022)

        next_result = self.update_umask(0o027, result & 0xffffffff)
        self.assertEqual(next_result >> 32, 0o077)
        self.assertEqual(next_result & 0xffffffff, 0o027 ^ 0o022)

    def test_discards_bits_outside_linux_permission_mask(self):
        result = self.update_umask(0xffffffff, 0)
        self.assertEqual(result >> 32, 0o022)
        self.assertEqual(result & 0xffffffff, 0o777 ^ 0o022)


class RustNumaPagesTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.library = rust_harness.load()
        cls.move = cls.library.kernel_user_move_pages
        cls.move.argtypes = [ctypes.POINTER(_SyscallFrame), ctypes.c_uint64]
        cls.move.restype = ctypes.c_int64
        cls.migrate = cls.library.kernel_user_migrate_pages
        cls.migrate.argtypes = [ctypes.POINTER(_SyscallFrame)]
        cls.migrate.restype = ctypes.c_int64

    def setUp(self):
        self.pages = ctypes.create_string_buffer(25)
        self.nodes = ctypes.create_string_buffer(13)
        self.status = ctypes.create_string_buffer(b"\xa5" * 14, 14)
        pages = ctypes.addressof(self.pages) + 1
        nodes = ctypes.addressof(self.nodes) + 1
        status = ctypes.addressof(self.status) + 1
        struct.pack_into("<QQQ", self.pages, 1, pages, 0, 1)
        struct.pack_into("<iii", self.nodes, 1, 0, 0, -1)
        self.plan = _install_user_plan(self, (pages, 24, 4), (nodes, 12, 4), (status, 12, 2))
        self.frame = _SyscallFrame(rax=LINUX_SYS_MOVE_PAGES, rdi=1, rsi=3, rdx=pages,
                                   r10=nodes, r8=status, r9=2)

    def test_per_page_results_and_target_node_precedence(self):
        self.assertEqual(self.move(self.frame, 0), 0)
        self.assertEqual(bytes(self.status), b"\xa5" + struct.pack("<iii", 0, -14, -19) + b"\xa5")
        self.frame.r10 = 0
        self.frame.r9 = 0
        self.assertEqual(self.move(self.frame, 0), 0)
        self.assertEqual(struct.unpack_from("<iii", self.status, 1), (0, -14, -14))

    def test_all_arrays_must_fit_before_the_first_store(self):
        for index in range(3):
            with self.subTest(index=index):
                segment = self.plan.segments[index]
                segment.memory_size -= 1
                self.assertEqual(self.move(self.frame, 0), -14)
                self.assertEqual(bytes(self.status), b"\xa5" * 14)
                segment.memory_size += 1
        self.frame.rsi = 1 << 28
        self.assertEqual(self.move(self.frame, 0), -14)

    def test_flags_capability_and_pid_precede_empty_array_success(self):
        frame = _SyscallFrame(rax=LINUX_SYS_MOVE_PAGES, rdi=2, r9=5)
        self.assertEqual(self.move(frame, 0), -22)
        frame.r9 = (1 << 32) | 4
        self.assertEqual(self.move(frame, 0), -1)
        self.assertEqual(self.move(frame, 1 << 23), -3)
        frame.rdi = (1 << 32) | 1
        self.assertEqual(self.move(frame, 1 << 23), 0)

    def test_migrate_validates_only_present_masks_with_active_bits(self):
        frame = _SyscallFrame(rax=LINUX_SYS_MIGRATE_PAGES, rdi=2, rsi=2, rdx=1, r10=1)
        self.assertEqual(self.migrate(frame), -3)
        frame.rdi = 0
        self.assertEqual(self.migrate(frame), -14)
        frame.rdx = self.frame.rdx
        self.assertEqual(self.migrate(frame), -14)
        frame.r10 = self.frame.r10
        self.assertEqual(self.migrate(frame), 0)
        frame.rdx = frame.r10 = 1
        frame.rsi = 1
        self.assertEqual(self.migrate(frame), 0)


class RustMemoryPolicyTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.library = rust_harness.load()
        cls.policy = cls.library.kernel_user_memory_policy
        cls.policy.argtypes = [ctypes.POINTER(_SyscallFrame), ctypes.POINTER(ctypes.c_uint8)]
        cls.policy.restype = ctypes.c_int64

    def setUp(self):
        self.current = ctypes.c_uint8(3)
        self.storage = ctypes.create_string_buffer(0x2000)
        self.page = (ctypes.addressof(self.storage) + 0xFFF) & ~0xFFF
        self.mask = self.page + 1
        self.output = self.page + 33
        self.plan = _install_user_plan(self, (self.page, 4096, 6))

    def call(self, number, a=0, b=0, c=0, d=0, e=0):
        frame = _SyscallFrame(rax=number, rdi=a, rsi=b, rdx=c, r10=d, r8=e)
        return self.policy(frame, self.current)

    def test_task_modes_flags_and_nodemask_bit_count(self):
        set_policy = LINUX_SYS_SET_MEMPOLICY
        ctypes.c_uint64.from_address(self.mask).value = 1 << 63
        self.assertEqual(self.call(set_policy, 0, self.mask, 64), 0)
        self.assertEqual(self.call(set_policy, 0, self.mask, 65), -22)
        self.assertEqual(self.current.value, 0)
        for mode in (2, 3, 5, 6):
            with self.subTest(mode=mode):
                self.assertEqual(self.call(set_policy, mode, self.mask, 65), -22)
                ctypes.c_uint64.from_address(self.mask).value = 1
                self.assertEqual(self.call(set_policy, mode, self.mask, 1), -22)
                self.assertEqual(self.call(set_policy, mode | 0xA000, self.mask, 2), 0)
                self.assertEqual(self.current.value, mode)
                ctypes.c_uint64.from_address(self.mask).value = 1 << 63
        self.assertEqual(self.call(set_policy, (1 << 32) | 1, 1, 1), 0)
        for mode, error in ((7, -22), (0xC001, -22), (2, -14)):
            self.assertEqual(self.call(set_policy, mode, 1, 64), error)
            self.assertEqual(self.current.value, 1)

    def test_query_writes_rounded_words_and_normalizes_local_mode(self):
        for mode, flags, address, expected, nodes in (
            (2, 0, 0, 2, 1), (4, 0, 0, 0, 0), (0, 4, 0, 0, 1),
            (3, 2, self.page, 0, 0), (3, 3, self.page, 0, 0),
            (5, 1 << 32, 0, 5, 1),
        ):
            with self.subTest(mode=mode, flags=flags):
                self.current.value = mode
                ctypes.memset(self.page, 0xA5, 64)
                self.assertEqual(self.call(LINUX_SYS_GET_MEMPOLICY, self.output, self.mask,
                                           65, address, flags), 0)
                self.assertEqual(ctypes.string_at(self.page, 18),
                                 b"\xa5" + nodes.to_bytes(16, "little") + b"\xa5")
                self.assertEqual(ctypes.string_at(self.output - 1, 6),
                                 b"\xa5" + expected.to_bytes(4, "little") + b"\xa5")

    def test_query_rejects_invalid_flags_before_copy_and_writes_mode_before_mask(self):
        get_policy = LINUX_SYS_GET_MEMPOLICY
        ctypes.memset(self.page, 0xA5, 4096)
        for bits, address, flags, error in (
            (0, 0, 0, -22), (32769, 0, 0, -22), (64, 0, 1, -22),
            (64, 0, 6, -22), (64, 0, 8, -22), (64, 1, 0, -22),
            (64, 1, 2, -14),
        ):
            self.assertEqual(self.call(get_policy, self.output, self.mask, bits, address, flags), error)
        self.assertEqual(ctypes.string_at(self.output, 4), b"\xa5" * 4)
        self.assertEqual(self.call(get_policy, self.output, self.mask, 32768), -14)
        self.assertEqual(ctypes.c_uint32.from_address(self.output).value, 3)
        self.assertEqual(ctypes.string_at(self.mask, 8), b"\xa5" * 8)
        self.assertEqual(self.call(get_policy, 0, self.page, 32768), 0)
        self.assertEqual(ctypes.string_at(self.page, 4096), b"\x01" + bytes(4095))

    def test_mbind_and_home_node_leave_task_policy_alone(self):
        ctypes.c_uint64.from_address(self.mask).value = 1
        bind = LINUX_SYS_MBIND
        self.assertEqual(self.call(bind, self.page, 4096, 2, self.mask, 64), 0)
        self.assertEqual(self.call(bind, self.page + 1, 0), -22)
        self.assertEqual(self.call(bind, self.page, 4097, 7), -22)
        self.assertEqual(self.call(bind, self.page, 4097, 0), -14)
        self.assertEqual(self.call(bind, self.page, 0, 2, 1, 64), -14)
        self.assertEqual(self.call(bind, self.page, 0, 4, self.mask, 64), -22)
        self.assertEqual(self.call(bind, 0, 0, 1), 0)
        home = LINUX_SYS_SET_MEMPOLICY_HOME_NODE
        self.assertEqual(self.call(home, self.page, 4096), 0)
        for args in ((1, 0), (0, 0, 1), (0, 0, 0, 1), (2**64 - 4096, 4096)):
            self.assertEqual(self.call(home, *args), -22)
        self.assertEqual(self.current.value, 3)


class RustMemoryControlTests(_RustDispatchCase):
    def test_rounds_both_ends_and_shares_mincore_coverage(self):
        base = 0x400000
        vector = (ctypes.c_uint8 * 3)(9, 9, 9)
        dst = ctypes.addressof(vector)
        _install_user_plan(self, (base, 8192, 4), (dst, 3, 2))
        for nr in (149, 150, 325):
            self.assertEqual(self.syscall(nr, base + 4095, 2, 1), 0)
            self.assertEqual(self.syscall(nr, base + 4095, 4097), 0)
            self.assertEqual(self.syscall(nr, base + 4095, 4098), -12)
            self.assertEqual(self.syscall(nr, base - 1, 2), -12)
            self.assertEqual(self.syscall(nr, -1, 0), 0)
            self.assertEqual(self.syscall(nr, -1, 1), -22)
            self.assertEqual(self.syscall(nr, -4096, 1), -22)
        self.assertEqual(self.syscall(26, base, 4097, 4), 0)
        self.assertEqual(self.syscall(27, base, 4097, dst), 0)
        self.assertEqual(list(vector), [1, 1, 9])
        for nr in (26, 27):
            third = dst if nr == 27 else 0
            self.assertEqual(self.syscall(nr, base, 8193, third), -12)
            self.assertEqual(self.syscall(nr, -4096, 4096, third), -12)
            self.assertEqual(self.syscall(nr, -4096, 1, third), -12)
        self.assertEqual(list(vector), [1, 1, 9])

    def test_flags_checked_before_empty_range(self):
        for flags in (0, 1, 2, 3, 4, 6, 1 << 32):
            self.assertEqual(self.syscall(26, 0, 0, flags), 0)
        for flags in (5, 7, 8, -1):
            self.assertEqual(self.syscall(26, 0, 0, flags), -22)
        self.assertEqual(self.syscall(26, 1, 0, 0), -22)
        self.assertEqual(self.syscall(325, 0, 0, 2), -22)
        self.assertEqual(self.syscall(325, 0, 0, (1 << 32) | 1), 0)
        for flags in (1, 2, 3, 5, 6, 7):
            self.assertEqual(self.syscall(151, flags), 0)
        for flags in (0, 4, 8, -1):
            self.assertEqual(self.syscall(151, flags), -22)
        self.assertEqual(self.syscall(152, -1), 0)

    def test_alignment_and_unavailable_protection_keys(self):
        self.assertEqual(self.syscall(28, 4096, 123, 1), 0)
        self.assertEqual(self.syscall(28, 4095, 123, 1), -22)
        self.assertEqual(self.syscall(330, 0, 3), -28)
        self.assertEqual(self.syscall(330, 0, 4), -22)
        self.assertEqual(self.syscall(330, 1, 0), -22)
        self.assertEqual(self.syscall(331, 0), -22)

    def test_private_barrier_registration_resets(self):
        reset = self.library.kernel_user_process_reset
        reset.argtypes = []
        reset.restype = None
        reset()
        self.addCleanup(reset)
        self.assertEqual(self.syscall(324, 0), 25)
        self.assertEqual(self.syscall(324, 8), -1)
        self.assertEqual(self.syscall(324, 16), 0)
        self.assertEqual(self.syscall(324, 8, 1), -22)
        self.assertEqual(self.syscall(324, 8), 0)
        reset()
        self.assertEqual(self.syscall(324, 8), -1)


class RustMembarrierTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.library = rust_harness.load()
        cls.membarrier = cls.library.kernel_user_membarrier_syscall
        cls.membarrier.argtypes = [
            ctypes.c_uint32, ctypes.c_uint32, ctypes.c_uint32
        ]
        cls.membarrier.restype = ctypes.c_uint64

    def call_membarrier(self, command, flags=0, registered=0):
        return self.membarrier(command, flags, registered)

    def test_query_lists_supported_commands(self):
        result = self.call_membarrier(0)
        self.assertEqual(result & 0xffffffff, 25)
        self.assertEqual(result >> 32, 0)

    def test_global_barrier_needs_no_registration(self):
        result = self.call_membarrier(1)
        self.assertEqual(result & 0xffffffff, 0)
        self.assertEqual(result >> 32, 0)

    def test_private_expedited_requires_registration(self):
        before = self.call_membarrier(8)
        self.assertEqual(before & 0xffffffff, 0xffffffff)
        self.assertEqual(before >> 32, 0)

        registered = self.call_membarrier(16)
        self.assertEqual(registered & 0xffffffff, 0)
        self.assertEqual(registered >> 32, 1)

        after = self.call_membarrier(8, registered=registered >> 32)
        self.assertEqual(after & 0xffffffff, 0)
        self.assertEqual(after >> 32, 1)

    def test_rejects_unknown_commands_and_nonzero_flags(self):
        self.assertEqual(self.call_membarrier(0, flags=1) & 0xffffffff, 0xffff_ffea)
        self.assertEqual(self.call_membarrier(2) & 0xffffffff, 0xffff_ffea)


class RustPrioritySyscallTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.library = rust_harness.load()
        cls.priority = cls.library.kernel_user_priority_syscall
        cls.priority.argtypes = [
            ctypes.c_uint64, ctypes.c_uint64, ctypes.c_uint64,
            ctypes.c_uint32, ctypes.c_int32,
        ]
        cls.priority.restype = ctypes.c_uint64

    def test_getpriority_translates_nice_to_linux_positive_result(self):
        for nice, expected in ((-20, 40), (0, 20), (19, 1)):
            with self.subTest(nice=nice):
                result = self.priority(140, 0, 0, 0, nice)
                self.assertEqual(result & 0xffffffff, expected)

    def test_setpriority_clamps_to_linux_nice_range(self):
        for requested, expected in ((-100, -20), (-20, -20), (0, 0), (19, 19), (100, 19)):
            with self.subTest(requested=requested):
                result = self.priority(141, 0, 0, requested & 0xffffffff, 0)
                self.assertEqual(result & 0xffffffff, 0)
                self.assertEqual(result >> 32, expected & 0xffffffff)

    def test_rejects_invalid_selector_and_nonexistent_targets(self):
        self.assertEqual(self.priority(140, 3, 0, 0, 0) & 0xffffffff, 0xffff_ffea)
        self.assertEqual(self.priority(140, 0, 2, 0, 0) & 0xffffffff, 0xffff_fffd)
        self.assertEqual(self.priority(140, 2, 1, 0, 0) & 0xffffffff, 0xffff_fffd)
        self.assertEqual(self.priority(140, 0x1_0000_0000, 0, 0, 0) & 0xffffffff, 0xffff_ffea)
        self.assertEqual(self.priority(140, 0, 0x1_0000_0001, 0, 0) & 0xffffffff, 0xffff_fffd)


class RustSchedPolicyUpdateTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.library = rust_harness.load()
        cls.update = cls.library.kernel_user_sched_policy_update
        cls.update.argtypes = [
            ctypes.c_uint64, ctypes.c_uint64, ctypes.c_uint64,
            ctypes.c_uint64, ctypes.c_uint32,
        ]
        cls.update.restype = ctypes.c_uint64

    def test_invalid_pid_and_null_parameter_return_linux_errors(self):
        self.assertEqual(self.update(144, (1 << 64) - 1, 0, 0, 0) & 0xffffffff, 0xffff_ffea)
        self.assertEqual(self.update(144, 1, 0, 0, 0) & 0xffffffff, 0xffff_ffea)
        param = ctypes.c_uint32(0)
        self.assertEqual(
            self.update(144, 2, 0, ctypes.addressof(param), 0) & 0xffffffff,
            0xffff_fffd,
        )

    def test_unknown_operation_is_rejected(self):
        self.assertEqual(self.update(999, 1, 0, 0, 0) & 0xffffffff, 0xffff_ffea)


class RustSchedGetaffinityTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.library = rust_harness.load()
        cls.getaffinity = cls.library.kernel_user_sched_getaffinity
        cls.getaffinity.argtypes = [
            ctypes.c_uint64, ctypes.c_uint64, ctypes.c_uint64
        ]
        cls.getaffinity.restype = ctypes.c_int64

    def test_rejects_noncurrent_pid_before_mask_validation(self):
        self.assertEqual(self.getaffinity(2, 8, 0), -3)
        self.assertEqual(self.getaffinity((1 << 64) - 1, 8, 0), -3)

    def test_rejects_short_or_non_word_sized_mask(self):
        self.assertEqual(self.getaffinity(0, 7, 0), -22)
        self.assertEqual(self.getaffinity(1, 9, 0), -22)


class RustUserIdReadTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.library = rust_harness.load()
        cls.read_ids = cls.library.kernel_user_ids_read
        cls.read_ids.argtypes = [
            ctypes.c_uint64, ctypes.c_uint64, ctypes.c_uint64,
            ctypes.c_uint64, ctypes.POINTER(ctypes.c_uint32),
        ]
        cls.read_ids.restype = ctypes.c_int64

    def setUp(self):
        self.ids = (ctypes.c_uint32 * 6)(1000, 1001, 1002, 2000, 2001, 2002)
        self.ids_ptr = ctypes.cast(self.ids, ctypes.POINTER(ctypes.c_uint32))

    def test_getuid_euid_gid_and_egid_read_the_expected_table_word(self):
        expected = [(102, 1000), (107, 1001), (104, 2000), (108, 2001)]
        for operation, value in expected:
            with self.subTest(operation=operation):
                self.assertEqual(
                    self.read_ids(operation, 0, 0, 0, self.ids_ptr), value
                )


class RustTimeSyscallTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.library = rust_harness.load()
        cls.time_read = cls.library.kernel_user_time_read
        cls.time_read.argtypes = [
            ctypes.c_void_p, ctypes.c_uint64, ctypes.c_uint64, ctypes.c_uint64
        ]
        cls.time_read.restype = ctypes.c_int64
        cls.times_read = cls.library.kernel_user_times_read
        cls.times_read.argtypes = [ctypes.c_void_p, ctypes.c_uint64, ctypes.c_uint64]
        cls.times_read.restype = ctypes.c_int64

    def test_time_returns_epoch_when_tsc_is_uncalibrated(self):
        self.assertEqual(self.time_read(None, 123, 0, 1_700_000_000), 1_700_000_000)

    def test_time_stores_calibrated_value_to_unaligned_output(self):
        storage = (ctypes.c_ubyte * 9)(*([0xA5] * 9))
        output = ctypes.c_void_p(ctypes.addressof(storage) + 1)
        epoch = 42
        result = self.time_read(output, 0, (1 << 64) - 1, epoch)
        self.assertIn(result, (epoch, epoch + 1))
        self.assertEqual(int.from_bytes(bytes(storage)[1:9], "little"), result)

    def test_times_zeroes_all_32_bytes_of_an_unaligned_tms_record(self):
        storage = (ctypes.c_ubyte * 33)(*([0xA5] * 33))
        output = ctypes.c_void_p(ctypes.addressof(storage) + 1)
        self.assertEqual(self.times_read(output, 0, 0), 0)
        self.assertEqual(bytes(storage)[1:33], b"\x00" * 32)

    def test_times_returns_zero_when_tsc_rate_is_below_user_hz(self):
        storage = (ctypes.c_ubyte * 32)(*([0xA5] * 32))
        self.assertEqual(self.times_read(ctypes.cast(storage, ctypes.c_void_p), 0, 99), 0)
        self.assertEqual(bytes(storage), b"\x00" * 32)
        self.assertEqual(self.times_read(None, 0, 0), 0)

    def test_times_returns_bounded_ticks_with_a_calibrated_tsc(self):
        result = self.times_read(None, 0, (1 << 64) - 1)
        self.assertGreaterEqual(result, 0)
        self.assertLessEqual(result, 100)


class RustSysinfoTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.library = rust_harness.load()
        cls.write_sysinfo = cls.library.kernel_user_sysinfo_write
        cls.write_sysinfo.argtypes = [
            ctypes.c_void_p, ctypes.c_uint64, ctypes.c_uint64,
            ctypes.c_uint64, ctypes.c_uint64,
        ]
        cls.write_sysinfo.restype = ctypes.c_int64

    def test_writes_sysinfo_fields_and_zeroes_the_rest_of_an_unaligned_buffer(self):
        storage = (ctypes.c_ubyte * 113)(*([0xA5] * 113))
        output = ctypes.c_void_p(ctypes.addressof(storage) + 1)
        self.assertEqual(self.write_sysinfo(output, 123, 0, 4096, 2048), 0)

        expected = bytearray(112)
        expected[32:40] = (4096).to_bytes(8, "little")
        expected[40:48] = (2048).to_bytes(8, "little")
        expected[80:82] = (1).to_bytes(2, "little")
        expected[104:108] = (4096).to_bytes(4, "little")
        self.assertEqual(bytes(storage)[0], 0xA5)
        self.assertEqual(bytes(storage)[1:113], bytes(expected))

    def test_returns_efault_for_null_output(self):
        self.assertEqual(self.write_sysinfo(None, 0, 0, 1, 1), -14)


class RustClockEntryTests(unittest.TestCase):
    SET_TIME = 1 << 25
    # Keep the elapsed whole seconds deterministic for live RDTSC calls.
    HZ = (1 << 64) - 1

    @classmethod
    def setUpClass(cls):
        cls.library = rust_harness.load()
        cls.dispatch = cls.library.kernel_user_clock_syscall
        cls.dispatch.argtypes = [
            ctypes.POINTER(_SyscallFrame), ctypes.c_uint64, ctypes.c_uint64,
            ctypes.POINTER(ctypes.c_uint64), ctypes.POINTER(ctypes.c_uint64),
            ctypes.c_uint64,
        ]
        cls.dispatch.restype = ctypes.c_int64

    def setUp(self):
        self.epoch = ctypes.c_uint64(123)
        self.zone = ctypes.c_uint64(77)
        self.storage = ctypes.create_string_buffer(210)
        self.ptr = ctypes.addressof(self.storage) + 1
        self.plan = _install_user_plan(self, (self.ptr, 208, 6))

    def call(self, number, first=0, second=0, caps=0, hz=HZ):
        frame = _SyscallFrame(rax=number, rdi=first, rsi=second)
        return self.dispatch(frame, 0, hz, self.epoch, self.zone, caps)

    def test_resolution_and_clock_selection_before_buffer_validation(self):
        for clock in (0, 1, 4, 5, 6, 7):
            with self.subTest(clock=clock):
                self.assertEqual(self.call(LINUX_SYS_CLOCK_GETRES, clock, 0, hz=0), 0)
                self.assertEqual(self.call(LINUX_SYS_CLOCK_GETRES, clock, self.ptr), 0)
                self.assertEqual(struct.unpack_from("<QQ", self.storage, 1), (0, 1))
                self.assertEqual(self.call(LINUX_SYS_CLOCK_GETTIME, clock, self.ptr), 0)
                self.assertEqual(struct.unpack_from("<Q", self.storage, 1)[0],
                                 self.epoch.value if clock in (0, 5) else 0)
        for clock in (2, 3, 8, 1 << 32):
            self.assertEqual(self.call(LINUX_SYS_CLOCK_GETRES, clock, 1), -22)
            self.assertEqual(self.call(LINUX_SYS_CLOCK_GETTIME, clock, 1), -22)
        self.assertEqual(self.call(LINUX_SYS_CLOCK_GETTIME, 0, 1, hz=0), -22)
        self.epoch.value = 0
        self.assertEqual(self.call(LINUX_SYS_CLOCK_GETTIME, 0, 1), -22)
        self.assertEqual(self.call(LINUX_SYS_CLOCK_GETTIME, 1, 1), -14)

    def test_optional_outputs_and_short_buffer_failures(self):
        ctypes.memset(self.ptr, 0xA5, 208)
        self.assertEqual(self.call(LINUX_SYS_GETTIMEOFDAY, self.ptr, self.ptr + 201), -14)
        self.assertEqual(self.call(LINUX_SYS_GETTIMEOFDAY, self.ptr + 193, self.ptr), -14)
        self.assertEqual(self.call(LINUX_SYS_TIME, self.ptr + 201), -14)
        self.assertEqual(self.call(LINUX_SYS_TIMES, self.ptr + 177), -14)
        self.assertEqual(bytes(self.storage)[1:209], b"\xa5" * 208)
        self.assertEqual(self.call(LINUX_SYS_TIME, 0, hz=0), 123)
        self.assertEqual(self.call(LINUX_SYS_TIME, self.ptr, hz=0), 123)
        self.assertEqual(struct.unpack_from("<Q", self.storage, 1), (123,))
        self.assertEqual(self.call(LINUX_SYS_TIMES, self.ptr, hz=0), 0)
        self.assertEqual(bytes(self.storage)[1:34], bytes(32) + b"\xa5")
        self.assertEqual(self.call(LINUX_SYS_GETTIMEOFDAY, 0, 0), 0)

    def test_clock_settime_range_fraction_and_privilege_order(self):
        settime = LINUX_SYS_CLOCK_SETTIME
        self.assertEqual(self.call(settime, 1, 1), -22)
        self.assertEqual(self.call(settime, 0, 1), -14)
        for seconds, nanos in ((-1, 0), (1, -1), (1, 1_000_000_000)):
            struct.pack_into("<qq", self.storage, 1, seconds, nanos)
            self.assertEqual(self.call(settime, 0, self.ptr), -22)
        struct.pack_into("<qq", self.storage, 1, 77, 999_999_999)
        self.assertEqual(self.call(settime, 0, self.ptr), -1)
        self.assertEqual(self.call(settime, 0, self.ptr, self.SET_TIME, hz=0), -22)
        self.assertEqual(self.epoch.value, 123)
        self.assertEqual(self.call(settime, 0, self.ptr, self.SET_TIME), 0)
        self.assertEqual(self.epoch.value, 77)

    def test_settimeofday_validation_and_timezone_round_trip(self):
        setday = LINUX_SYS_SETTIMEOFDAY
        zone = self.ptr + 16
        self.assertEqual(self.call(setday), -1)
        struct.pack_into("<qq", self.storage, 1, -1, 1_000_000)
        self.assertEqual(self.call(setday, self.ptr, 1), -22)
        struct.pack_into("<qq", self.storage, 1, -1, 0)
        self.assertEqual(self.call(setday, self.ptr, 1), -14)
        self.assertEqual(self.call(setday, self.ptr, zone), -22)
        struct.pack_into("<qq", self.storage, 1, 456, 999_999)
        for minutes in (-901, 901):
            struct.pack_into("<ii", self.storage, 17, minutes, 3)
            self.assertEqual(self.call(setday, self.ptr, zone), -1)
            self.assertEqual(self.call(setday, self.ptr, zone, self.SET_TIME), -22)
            self.assertEqual((self.epoch.value, self.zone.value), (123, 77))
        for minutes in (-900, 900):
            struct.pack_into("<ii", self.storage, 17, minutes, 3)
            self.assertEqual(self.call(setday, self.ptr, zone, self.SET_TIME), 0)
            ctypes.memset(self.ptr, 0, 24)
            self.assertEqual(self.call(LINUX_SYS_GETTIMEOFDAY, self.ptr, zone, hz=0), 0)
            self.assertEqual(struct.unpack_from("<qqii", self.storage, 1), (456, 0, minutes, 3))

    def test_timex_clock_id_mode_and_full_record_checks(self):
        for clock, error in ((1, -95), (9, -95), (10, -22), (11, -95), (12, -22)):
            self.assertEqual(self.call(LINUX_SYS_CLOCK_ADJTIME, clock, 0), error)
        self.assertEqual(self.call(LINUX_SYS_ADJTIMEX, self.ptr + 1), -14)
        struct.pack_into("<I", self.storage, 1, 1)
        self.assertEqual(self.call(LINUX_SYS_ADJTIMEX, self.ptr), -1)
        self.assertEqual(self.call(LINUX_SYS_CLOCK_ADJTIME, 0, self.ptr, self.SET_TIME), -22)
        struct.pack_into("<I", self.storage, 1, 0)
        self.assertEqual(self.call(LINUX_SYS_CLOCK_ADJTIME, 0, self.ptr, hz=0), 5)
        self.assertEqual(struct.unpack_from("<I", self.storage, 41), (0x40,))
        self.assertEqual(struct.unpack_from("<Q", self.storage, 73), (123,))


class RustClockSyscallTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.library = rust_harness.load()
        cls.clock_gettime = cls.library.kernel_user_clock_gettime
        cls.clock_gettime.argtypes = [
            ctypes.c_void_p, ctypes.c_uint64, ctypes.c_uint64, ctypes.c_uint64
        ]
        cls.clock_gettime.restype = ctypes.c_int64
        cls.clock_getres = cls.library.kernel_user_clock_getres
        cls.clock_getres.argtypes = [ctypes.c_void_p]
        cls.clock_getres.restype = ctypes.c_int64
        cls.gettimeofday = cls.library.kernel_user_gettimeofday
        cls.gettimeofday.argtypes = [
            ctypes.c_void_p, ctypes.c_void_p, ctypes.c_uint64,
            ctypes.c_uint64, ctypes.c_uint64, ctypes.c_uint64
        ]
        cls.gettimeofday.restype = ctypes.c_int64

    def test_clock_gettime_writes_an_unaligned_timespec(self):
        storage = (ctypes.c_ubyte * 17)(*([0xA5] * 17))
        output = ctypes.c_void_p(ctypes.addressof(storage) + 1)
        self.assertEqual(self.clock_gettime(output, 0, (1 << 64) - 1, 7), 0)
        self.assertEqual(int.from_bytes(bytes(storage)[1:9], "little"), 7)
        self.assertLess(int.from_bytes(bytes(storage)[9:17], "little"), 1_000_000_000)

    def test_clock_getres_accepts_null_and_writes_one_nanosecond(self):
        self.assertEqual(self.clock_getres(None), 0)
        storage = (ctypes.c_ubyte * 17)(*([0xA5] * 17))
        output = ctypes.c_void_p(ctypes.addressof(storage) + 1)
        self.assertEqual(self.clock_getres(output), 0)
        self.assertEqual(int.from_bytes(bytes(storage)[1:9], "little"), 0)
        self.assertEqual(int.from_bytes(bytes(storage)[9:17], "little"), 1)

    def test_gettimeofday_writes_unaligned_timeval_and_timezone(self):
        tv_storage = (ctypes.c_ubyte * 17)(*([0xA5] * 17))
        tz_storage = (ctypes.c_ubyte * 9)(*([0xA5] * 9))
        tv = ctypes.c_void_p(ctypes.addressof(tv_storage) + 1)
        tz = ctypes.c_void_p(ctypes.addressof(tz_storage) + 1)
        timezone = 0xFFFFFFFFFFFFFFC4
        self.assertEqual(self.gettimeofday(tv, tz, 0, 0, 1_700_000_000, timezone), 0)
        self.assertEqual(int.from_bytes(bytes(tv_storage)[1:9], "little"), 1_700_000_000)
        self.assertEqual(int.from_bytes(bytes(tv_storage)[9:17], "little"), 0)
        self.assertEqual(int.from_bytes(bytes(tz_storage)[1:9], "little"), timezone)

    def test_gettimeofday_allows_a_null_timeval_when_timezone_is_requested(self):
        tz_storage = (ctypes.c_ubyte * 8)()
        self.assertEqual(
            self.gettimeofday(None, ctypes.cast(tz_storage, ctypes.c_void_p), 0, 0, 1, 42), 0
        )
        self.assertEqual(int.from_bytes(bytes(tz_storage), "little"), 42)


class RustConsoleIoctlQueryTests(_RustDispatchCase):
    IOCTL = 16
    TIOCSCTTY = 0x540E
    TIOCGPGRP = 0x540F
    TIOCGWINSZ = 0x5413
    TIOCSWINSZ = 0x5414
    FIONREAD = 0x541B
    TIOCGSID = 0x5429

    def setUp(self):
        self.library.kernel_user_terminal_reset()
        stdin = ctypes.c_ubyte.in_dll(self.library, "kernel_user_fd_xor")
        self.addCleanup(setattr, stdin, "value", stdin.value)
        stdin.value = 0
        self.plan = _UserBreakPlan.in_dll(self.library, "kernel_elf64_test_plan")
        original = bytes(self.plan)
        self.addCleanup(ctypes.memmove, ctypes.addressof(self.plan), original, len(original))
        ctypes.memset(ctypes.addressof(self.plan), 0, len(original))
        self.plan.flags = 1
        self.plan.segment_count = 1

    def map_output(self, address, size):
        self.plan.segments[0].virtual_address = address
        self.plan.segments[0].memory_size = size
        self.plan.segments[0].flags = 2

    def test_pgrp_sid_and_fionread_write_expected_unaligned_words(self):
        # Take the terminal; it stays the controlling one of session 1.
        self.assertEqual(self.syscall(self.IOCTL, 0, self.TIOCSCTTY, 0), 0)
        for request, expected in (
            (self.TIOCGPGRP, 1),
            ((1 << 32) | self.TIOCGPGRP, 1),
            (self.TIOCGSID, 1),
            (self.FIONREAD, 0),
        ):
            with self.subTest(request=request):
                storage = (ctypes.c_ubyte * 6)(*([0xA5] * 6))
                pointer = ctypes.addressof(storage) + 1
                self.map_output(pointer, 4)
                self.assertEqual(self.syscall(self.IOCTL, 0, request, pointer), 0)
                self.assertEqual(bytes(storage)[1:5], expected.to_bytes(4, "little"))
                self.assertEqual(storage[0], 0xA5)
                self.assertEqual(storage[5], 0xA5)

    def test_winsize_reports_default_dimensions_and_saved_record(self):
        storage = (ctypes.c_ubyte * 10)(*([0xA5] * 10))
        pointer = ctypes.addressof(storage) + 1
        self.map_output(pointer, 8)
        self.assertEqual(self.syscall(self.IOCTL, 0, self.TIOCGWINSZ, pointer), 0)
        default = struct.pack("<HHHH", 24, 80, 0, 0)
        self.assertEqual(bytes(storage)[1:9], default)
        saved = 0x123456789ABCDEF0
        self.plan.segments[0].flags = 6
        ctypes.memmove(pointer, saved.to_bytes(8, "little"), 8)
        self.assertEqual(self.syscall(self.IOCTL, 0, self.TIOCSWINSZ, pointer), 0)
        try:
            ctypes.memset(pointer, 0, 8)
            self.assertEqual(self.syscall(self.IOCTL, 0, self.TIOCGWINSZ, pointer), 0)
            self.assertEqual(bytes(storage)[1:9], saved.to_bytes(8, "little"))
            self.assertEqual((storage[0], storage[9]), (0xA5, 0xA5))
        finally:
            ctypes.memmove(pointer, default, 8)
            self.assertEqual(self.syscall(self.IOCTL, 0, self.TIOCSWINSZ, pointer), 0)

    def test_bad_output_range_and_unknown_request_preserve_errors(self):
        storage = (ctypes.c_ubyte * 8)(*([0xA5] * 8))
        self.assertEqual(self.syscall(self.IOCTL, 0, self.TIOCGWINSZ, 0), -14)
        pointer = ctypes.addressof(storage)
        self.map_output(pointer, 7)
        self.assertEqual(self.syscall(self.IOCTL, 0, self.TIOCGWINSZ, pointer), -14)
        self.assertEqual(bytes(storage), bytes([0xA5] * 8))
        self.assertEqual(self.syscall(self.IOCTL, 0, 0xDEAD, 0), -25)


class RustUtsnameSyscallTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.library = rust_harness.load()
        cls.uname = cls.library.kernel_user_uname
        cls.uname.argtypes = [ctypes.c_uint64]
        cls.uname.restype = ctypes.c_int64
        cls.set_name = cls.library.kernel_user_set_utsname
        cls.set_name.argtypes = [ctypes.POINTER(_SyscallFrame), ctypes.c_uint64]
        cls.set_name.restype = ctypes.c_int64
        cls.write_utsname = cls.library.kernel_user_utsname_write
        cls.write_utsname.argtypes = [ctypes.c_void_p]
        cls.write_utsname.restype = ctypes.c_int64
        cls.set_utsname = cls.library.kernel_user_utsname_set
        cls.set_utsname.argtypes = [ctypes.c_uint64, ctypes.c_void_p, ctypes.c_uint64]
        cls.set_utsname.restype = ctypes.c_int64

    def setUp(self):
        for field, value in ((1, b"project-assembly"), (5, b"(none)")):
            source = ctypes.create_string_buffer(value)
            self.assertEqual(
                self.set_utsname(field, ctypes.cast(source, ctypes.c_void_p), len(value)),
                0,
            )

    def test_syscall_permissions_size_and_range_failures_leave_record_unchanged(self):
        storage = ctypes.create_string_buffer(b"\xa5" * 392, 392)
        address = ctypes.addressof(storage) + 1
        plan = _install_user_plan(self, (address, 389, 2))
        frame = _SyscallFrame(rax=LINUX_SYS_SETHOSTNAME, rdi=address, rsi=65)
        self.assertEqual(self.set_name(frame, 0), -1)
        self.assertEqual(self.set_name(frame, 1 << 21), -22)
        frame.rsi = 2
        self.assertEqual(self.set_name(frame, 1 << 21), -14)
        self.assertEqual(self.uname(address), -14)
        self.assertEqual(bytes(storage), b"\xa5" * 392)
        plan.segments[0].memory_size = 390
        self.assertEqual(self.uname(address), 0)
        self.assertEqual(bytes(storage)[66:131], b"project-assembly" + bytes(49))
        self.assertEqual((storage[0], storage[391]), (b"\xa5", b"\xa5"))

    def test_syscalls_copy_exactly_64_bytes_and_clear_empty_domain(self):
        name = ctypes.create_string_buffer(b"n" * 64, 64)
        record = ctypes.create_string_buffer(390)
        source, output = ctypes.addressof(name), ctypes.addressof(record)
        _install_user_plan(self, (source, 64, 4), (output, 390, 2))
        frame = _SyscallFrame(rax=LINUX_SYS_SETHOSTNAME, rdi=source, rsi=64)
        self.assertEqual(self.set_name(frame, 1 << 21), 0)
        frame.rax, frame.rsi, frame.rdi = LINUX_SYS_SETDOMAINNAME, 0, 0
        self.assertEqual(self.set_name(frame, 1 << 21), -14)
        frame.rdi = source
        self.assertEqual(self.set_name(frame, 1 << 21), 0)
        self.assertEqual(self.uname(output), 0)
        self.assertEqual(bytes(record)[65:130], b"n" * 64 + b"\0")
        self.assertEqual(bytes(record)[325:], bytes(65))

    def test_uname_returns_all_six_padded_default_fields(self):
        storage = (ctypes.c_ubyte * 391)(*([0xA5] * 391))
        output = ctypes.c_void_p(ctypes.addressof(storage) + 1)
        self.assertEqual(self.write_utsname(output), 0)
        fields = [
            b"Linux",
            b"project-assembly",
            b"6.1.0-project-assembly",
            b"#1 Project Assembly",
            b"x86_64",
            b"(none)",
        ]
        expected = b"".join(value + bytes(65 - len(value)) for value in fields)
        self.assertEqual(bytes(storage)[0], 0xA5)
        self.assertEqual(bytes(storage)[1:391], expected)

    def test_sethostname_and_setdomainname_update_their_fields_with_zero_padding(self):
        hostname = ctypes.create_string_buffer(b"node")
        self.assertEqual(
            self.set_utsname(1, ctypes.cast(hostname, ctypes.c_void_p), 4), 0
        )
        self.assertEqual(self.set_utsname(5, None, 0), 0)

        storage = (ctypes.c_ubyte * 390)()
        self.assertEqual(
            self.write_utsname(ctypes.cast(storage, ctypes.c_void_p)), 0
        )
        record = bytes(storage)
        self.assertEqual(record[65:130], b"node" + bytes(61))
        self.assertEqual(record[325:390], bytes(65))
        self.assertEqual(record[:65], b"Linux" + bytes(60))
        version = b"6.1.0-project-assembly"
        self.assertEqual(record[130:195], version + bytes(65 - len(version)))

    def test_rejects_unknown_fields_oversized_names_and_bad_pointers(self):
        self.assertEqual(self.set_utsname(0, None, 0), -22)
        self.assertEqual(self.set_utsname(6, None, 0), -22)
        self.assertEqual(self.set_utsname(1, None, 65), -22)
        self.assertEqual(self.set_utsname(1, None, 1), -14)
        self.assertEqual(self.write_utsname(None), -14)


class RustGroupsSyscallTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.library = rust_harness.load()
        cls.getgroups = cls.library.kernel_user_getgroups
        cls.getgroups.argtypes = [ctypes.POINTER(_SyscallFrame), ctypes.c_void_p, ctypes.c_uint32]
        cls.getgroups.restype = ctypes.c_int64
        cls.setgroups = cls.library.kernel_user_setgroups
        cls.setgroups.argtypes = [
            ctypes.POINTER(_SyscallFrame), ctypes.c_void_p, ctypes.POINTER(ctypes.c_uint32),
            ctypes.c_uint64,
        ]
        cls.setgroups.restype = ctypes.c_int64
        cls.copy_groups = cls.library.kernel_user_groups_copy
        cls.copy_groups.argtypes = [ctypes.c_void_p, ctypes.c_void_p, ctypes.c_uint32]
        cls.copy_groups.restype = ctypes.c_int64
        cls.replace_groups = cls.library.kernel_user_groups_replace
        cls.replace_groups.argtypes = [
            ctypes.c_void_p, ctypes.c_void_p, ctypes.c_void_p, ctypes.c_uint32
        ]
        cls.replace_groups.restype = ctypes.c_int64

    def setUp(self):
        self.groups = (ctypes.c_uint32 * 32)(*([99] * 32))
        self.count = ctypes.c_uint32(2)

    def test_count_queries_and_size_errors_precede_output_validation(self):
        _install_user_plan(self)
        for size, result in ((0, 2), (1 << 32, 2), (1, -22), (0xFFFFFFFF, -22), (2, -14)):
            with self.subTest(size=size):
                frame = _SyscallFrame(rdi=size)
                self.assertEqual(self.getgroups(frame, self.groups, self.count), result)
        self.assertEqual(self.getgroups(_SyscallFrame(rdi=10), self.groups, 0), 0)

    def test_setgroups_error_order_uses_the_32_bit_count(self):
        _install_user_plan(self)
        for size, caps, error in (
            (65537, 0, -22), (65536, 0, -1), (0, 0, -1),
            (65536, 64, -12), (33, 64, -12), (32, 64, -14),
        ):
            with self.subTest(size=size, caps=caps):
                frame = _SyscallFrame(rdi=size)
                self.assertEqual(self.setgroups(frame, self.groups, self.count, caps), error)
                self.assertEqual(self.count.value, 2)
                self.assertEqual(list(self.groups), [99] * 32)
        self.assertEqual(self.setgroups(_SyscallFrame(rdi=1 << 32), self.groups, self.count, 64), 0)
        self.assertEqual(self.count.value, 0)

    def test_full_group_list_round_trip_checks_all_input_before_commit(self):
        data = ctypes.create_string_buffer(130)
        output = ctypes.create_string_buffer(b"\xa5" * 130, 130)
        src = ctypes.addressof(data) + 1
        dest = ctypes.addressof(output) + 1
        plan = _install_user_plan(self, (src, 128, 4), (dest, 127, 2))
        frame = _SyscallFrame(rdi=(1 << 32) | 32, rsi=src)
        struct.pack_into("<32I", data, 1, *range(31), 0xFFFFFFFF)
        self.assertEqual(self.setgroups(frame, self.groups, self.count, 64), -22)
        self.assertEqual(list(self.groups), [99] * 32)
        self.assertEqual(self.count.value, 2)
        struct.pack_into("<I", data, 125, 31)
        self.assertEqual(self.setgroups(frame, self.groups, self.count, 64), 0)
        self.assertEqual(self.count.value, 32)
        frame.rdi, frame.rsi = 100, dest
        self.assertEqual(self.getgroups(frame, self.groups, self.count), -14)
        self.assertEqual(bytes(output), b"\xa5" * 130)
        plan.segments[1].memory_size = 128
        self.assertEqual(self.getgroups(frame, self.groups, self.count), 32)
        self.assertEqual(bytes(output), b"\xa5" + bytes(data)[1:129] + b"\xa5")

    def test_getgroups_copies_unaligned_group_ids(self):
        self.groups[0], self.groups[1], self.groups[2] = 10, 20, 30
        storage = (ctypes.c_ubyte * 13)(*([0xA5] * 13))
        output = ctypes.c_void_p(ctypes.addressof(storage) + 1)
        self.assertEqual(
            self.copy_groups(output, ctypes.cast(self.groups, ctypes.c_void_p), 3),
            0,
        )
        self.assertEqual(bytes(storage)[0], 0xA5)
        self.assertEqual(
            bytes(storage)[1:13],
            b"".join(x.to_bytes(4, "little") for x in (10, 20, 30)),
        )

    def test_setgroups_replaces_values_and_publishes_count(self):
        values = (ctypes.c_uint32 * 3)(10, 20, 30)
        self.assertEqual(
            self.replace_groups(
                ctypes.cast(self.groups, ctypes.c_void_p),
                ctypes.byref(self.count),
                ctypes.cast(values, ctypes.c_void_p),
                3,
            ),
            0,
        )
        self.assertEqual(self.count.value, 3)
        self.assertEqual(list(self.groups[:3]), [10, 20, 30])
        self.assertEqual(self.groups[3], 99)

    def test_invalid_gid_leaves_old_group_state_unchanged(self):
        values = (ctypes.c_uint32 * 2)(10, 0xFFFFFFFF)
        before = list(self.groups)
        self.assertEqual(
            self.replace_groups(
                ctypes.cast(self.groups, ctypes.c_void_p),
                ctypes.byref(self.count),
                ctypes.cast(values, ctypes.c_void_p),
                2,
            ),
            -22,
        )
        self.assertEqual(self.count.value, 2)
        self.assertEqual(list(self.groups), before)

    def test_zero_count_capacity_and_pointer_errors(self):
        self.assertEqual(
            self.replace_groups(
                ctypes.cast(self.groups, ctypes.c_void_p), ctypes.byref(self.count), None, 0
            ),
            0,
        )
        self.assertEqual(self.count.value, 0)
        values = (ctypes.c_uint32 * 1)(1)
        self.assertEqual(
            self.replace_groups(
                ctypes.cast(self.groups, ctypes.c_void_p),
                ctypes.byref(self.count),
                ctypes.cast(values, ctypes.c_void_p),
                33,
            ),
            -12,
        )
        self.assertEqual(
            self.copy_groups(None, ctypes.cast(self.groups, ctypes.c_void_p), 1), -14
        )
        self.assertEqual(self.copy_groups(None, None, 0), 0)


class RustArchPrctlTests(unittest.TestCase):
    ARCH_SET_FS = 0x1002
    ARCH_GET_FS = 0x1003
    USER_LIMIT = 0x0000800000000000

    @classmethod
    def setUpClass(cls):
        cls.library = rust_harness.load()
        cls.arch_prctl = cls.library.kernel_user_arch_prctl_host
        cls.arch_prctl.argtypes = [ctypes.c_uint64] * 6
        cls.arch_prctl.restype = ctypes.c_int64

    def setUp(self):
        self.saved_flag = ctypes.c_uint8(0)
        self.saved_base = ctypes.c_uint64(0xDEADBEEF)
        self.current_base = ctypes.c_uint64(0x123456789ABCDEF0)

    def call_arch_prctl(self, operation, argument, writable=1):
        return self.arch_prctl(
            operation,
            argument,
            ctypes.addressof(self.saved_flag),
            ctypes.addressof(self.saved_base),
            ctypes.addressof(self.current_base),
            writable,
        )

    def test_set_fs_saves_original_base_only_once(self):
        self.assertEqual(self.call_arch_prctl(self.ARCH_SET_FS, 0x0000222233334444), 0)
        self.assertEqual(self.saved_flag.value, 1)
        self.assertEqual(self.saved_base.value, 0x123456789ABCDEF0)
        self.assertEqual(self.current_base.value, 0x0000222233334444)
        self.assertEqual(self.call_arch_prctl(self.ARCH_SET_FS, 0x0000555566667777), 0)
        self.assertEqual(self.saved_flag.value, 1)
        self.assertEqual(self.saved_base.value, 0x123456789ABCDEF0)
        self.assertEqual(self.current_base.value, 0x0000555566667777)

    def test_get_fs_writes_the_full_unaligned_value(self):
        output = ctypes.create_string_buffer(16)
        pointer = ctypes.addressof(output) + 1
        self.assertEqual(self.call_arch_prctl(self.ARCH_GET_FS, pointer), 0)
        self.assertEqual(ctypes.c_uint64.from_buffer(output, 1).value, 0x123456789ABCDEF0)

    def test_invalid_get_pointer_and_invalid_set_address_return_linux_errors(self):
        self.assertEqual(self.call_arch_prctl(self.ARCH_GET_FS, 0, writable=0), -14)
        self.assertEqual(self.call_arch_prctl(self.ARCH_SET_FS, self.USER_LIMIT), -1)
        self.assertEqual(self.saved_flag.value, 0)
        self.assertEqual(self.saved_base.value, 0xDEADBEEF)
        self.assertEqual(self.current_base.value, 0x123456789ABCDEF0)

    def test_unknown_operation_returns_einval_before_pointer_validation(self):
        self.assertEqual(self.call_arch_prctl(0x9999, 0, writable=0), -22)


class RustPrctlDispatchTests(_RustDispatchCase):
    def setUp(self):
        self.reset = self.library.kernel_user_process_reset
        self.reset.argtypes = []
        self.reset.restype = None
        self.reset()
        self.addCleanup(self.reset)

    def test_names_require_full_records_and_reset(self):
        source = ctypes.create_string_buffer(b"abcdefghijklmnop", 16)
        target = ctypes.create_string_buffer(16)
        src, dst = ctypes.addressof(source), ctypes.addressof(target)
        _install_user_plan(self, (src, 16, 4), (dst, 16, 2))
        self.assertEqual(self.syscall(157, 16, dst), 0)
        self.assertEqual(target.raw, b"init" + bytes(12))
        self.assertEqual(self.syscall(157, 15, src), 0)
        self.assertEqual(self.syscall(157, 15, src + 1), -14)
        self.assertEqual(self.syscall(157, 15, dst), -14)
        self.assertEqual(self.syscall(157, 16, src), -14)
        self.assertEqual(self.syscall(157, 16, dst + 1), -14)
        self.assertEqual(target.raw, b"init" + bytes(12))
        self.assertEqual(self.syscall(157, 16, dst), 0)
        self.assertEqual(target.raw, b"abcdefghijklmno\0")
        self.reset()
        self.assertEqual(self.syscall(157, 16, dst), 0)
        self.assertEqual(target.raw, b"init" + bytes(12))

    def test_unaligned_integer_outputs_are_checked_before_storing(self):
        word = ctypes.create_string_buffer(b"abcdef", 6)
        addr = ctypes.addressof(word) + 1
        _install_user_plan(self, (addr, 4, 2))
        self.assertEqual(self.syscall(157, 1, 64), 0)
        self.assertEqual(self.syscall(157, 1, 65), -22)
        self.assertEqual(self.syscall(157, 2, addr + 1), -14)
        self.assertEqual(word.raw, b"abcdef")
        self.assertEqual(self.syscall(157, 2, addr), 0)
        self.assertEqual(word.raw, b"a@" + bytes(3) + b"f")
        self.assertEqual(self.syscall(157, 36, 1 << 40), 0)
        self.assertEqual(self.syscall(157, 37, 0), -14)
        self.assertEqual(self.syscall(157, 37, addr), 0)
        self.assertEqual(word.raw, b"a\x01" + bytes(3) + b"f")

    def test_option_bounds_defaults_and_shared_keepcaps(self):
        keep = ctypes.c_uint8.in_dll(self.library, "kernel_user_keepcaps")
        self.assertEqual(self.syscall(157, 3), 1)
        self.assertEqual(self.syscall(157, 4, 0), 0)
        self.assertEqual(self.syscall(157, 4, 2), -22)
        self.assertEqual(self.syscall(157, 3), 0)
        self.assertEqual(self.syscall(157, 8, 1), 0)
        self.assertEqual(self.syscall(157, 8, 1 << 32), -22)
        self.assertEqual(self.syscall(157, 7), 1)
        self.assertEqual(keep.value, 1)
        self.assertEqual(self.syscall(157, 21), 0)
        self.assertEqual(self.syscall(157, 23, 40), 1)
        self.assertEqual(self.syscall(157, 23, 41), -22)
        self.assertEqual(self.syscall(157, (1 << 32) | 3), -22)
        self.assertEqual(self.syscall(157, 30), 50000)
        self.assertEqual(self.syscall(157, 29, 1 << 40), 0)
        self.assertEqual(self.syscall(157, 30), 1 << 40)
        self.assertEqual(self.syscall(157, 29, 0), 0)
        self.assertEqual(self.syscall(157, 30), 50000)
        self.reset()
        self.assertEqual(keep.value, 0)
        self.assertEqual(self.syscall(157, 3), 1)

    def test_required_zero_arguments_and_sticky_no_new_privileges(self):
        for setter, getter in ((38, 39), (41, 42)):
            for rest in ((1, 0, 0), (0, 1, 0), (0, 0, 1)):
                self.assertEqual(self.syscall(157, setter, 1, *rest), -22)
                self.assertEqual(self.syscall(157, getter, 0, *rest), -22)
            self.assertEqual(self.syscall(157, getter, 1), -22)
            self.assertEqual(self.syscall(157, getter), 0)
            self.assertEqual(self.syscall(157, setter, 1, 0, 0, 0, 42), 0)
            self.assertEqual(self.syscall(157, getter), 1)
        self.assertEqual(self.syscall(157, 38, 0), -22)
        self.assertEqual(self.syscall(157, 39), 1)
        self.assertEqual(self.syscall(157, 41, 0), 0)
        self.assertEqual(self.syscall(157, 42), 0)
        self.reset()
        self.assertEqual(self.syscall(157, 39), 0)


class RustPrctlNameTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.library = rust_harness.load()
        cls.get_name = cls.library.kernel_user_prctl_name_get
        cls.get_name.argtypes = [
            ctypes.c_void_p, ctypes.c_void_p, ctypes.c_void_p, ctypes.c_void_p
        ]
        cls.get_name.restype = ctypes.c_int64
        cls.set_name = cls.library.kernel_user_prctl_name_set
        cls.set_name.argtypes = [ctypes.c_void_p, ctypes.c_void_p, ctypes.c_void_p]
        cls.set_name.restype = ctypes.c_int64

    def test_get_name_uses_the_initial_default_record(self):
        output = (ctypes.c_ubyte * 16)(*([0xA5] * 16))
        current = (ctypes.c_ubyte * 16)(*([0xCC] * 16))
        flag = ctypes.c_ubyte(0)
        default = (ctypes.c_ubyte * 16).from_buffer_copy(b"init" + bytes(12))
        self.assertEqual(
            self.get_name(
                ctypes.cast(output, ctypes.c_void_p),
                ctypes.cast(current, ctypes.c_void_p),
                ctypes.byref(flag),
                ctypes.cast(default, ctypes.c_void_p),
            ),
            0,
        )
        self.assertEqual(bytes(output), b"init" + bytes(12))

    def test_set_name_stops_at_nul_and_get_name_returns_padded_record(self):
        source = (ctypes.c_ubyte * 16).from_buffer_copy(b"ab" + bytes([0]) + b"c" + bytes(12))
        current = (ctypes.c_ubyte * 16)(*([0xA5] * 16))
        flag = ctypes.c_ubyte(0)
        self.assertEqual(
            self.set_name(
                ctypes.cast(source, ctypes.c_void_p),
                ctypes.cast(current, ctypes.c_void_p),
                ctypes.byref(flag),
            ),
            0,
        )
        self.assertEqual(flag.value, 1)
        self.assertEqual(bytes(current), b"ab" + bytes(14))
        output = (ctypes.c_ubyte * 16)()
        default = (ctypes.c_ubyte * 16).from_buffer_copy(b"init" + bytes(12))
        self.assertEqual(
            self.get_name(
                ctypes.cast(output, ctypes.c_void_p),
                ctypes.cast(current, ctypes.c_void_p),
                ctypes.byref(flag),
                ctypes.cast(default, ctypes.c_void_p),
            ),
            0,
        )
        self.assertEqual(bytes(output), bytes(current))

    def test_set_name_truncates_to_fifteen_bytes(self):
        source = (ctypes.c_ubyte * 16).from_buffer_copy(b"abcdefghijklmnop")
        current = (ctypes.c_ubyte * 16)()
        flag = ctypes.c_ubyte(0)
        self.assertEqual(
            self.set_name(
                ctypes.cast(source, ctypes.c_void_p),
                ctypes.cast(current, ctypes.c_void_p),
                ctypes.byref(flag),
            ),
            0,
        )
        self.assertEqual(bytes(current), b"abcdefghijklmno" + bytes([0]))

    def test_name_helpers_reject_null_pointers(self):
        self.assertEqual(self.get_name(None, None, None, None), -14)
        self.assertEqual(self.set_name(None, None, None), -14)


class RustAdjtimexSyscallTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.library = rust_harness.load()
        cls.read_timex = cls.library.kernel_user_adjtimex_read
        cls.read_timex.argtypes = [
            ctypes.c_void_p, ctypes.c_uint64, ctypes.c_uint64, ctypes.c_uint64
        ]
        cls.read_timex.restype = ctypes.c_int64

    def test_returns_time_error_and_populates_the_read_only_timex_record(self):
        storage = (ctypes.c_ubyte * 209)(*([0xA5] * 209))
        output = ctypes.c_void_p(ctypes.addressof(storage) + 1)
        epoch = 1_700_000_000
        self.assertEqual(self.read_timex(output, 123, 0, epoch), 5)

        expected = bytearray(208)
        expected[24:32] = (16_000_000).to_bytes(8, "little")
        expected[32:40] = (16_000_000).to_bytes(8, "little")
        expected[40:44] = (0x40).to_bytes(4, "little")
        expected[48:56] = (2).to_bytes(8, "little", signed=True)
        expected[56:64] = (1).to_bytes(8, "little", signed=True)
        expected[64:72] = (500 << 16).to_bytes(8, "little", signed=True)
        expected[72:80] = epoch.to_bytes(8, "little", signed=True)
        expected[80:88] = (0).to_bytes(8, "little", signed=True)
        expected[88:96] = (10_000).to_bytes(8, "little", signed=True)
        self.assertEqual(bytes(storage)[0], 0xA5)
        self.assertEqual(bytes(storage)[1:209], bytes(expected))

    def test_returns_efault_for_null_buffer(self):
        self.assertEqual(self.read_timex(None, 0, 0, 1_700_000_000), -14)


class RustGetcpuTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.library = rust_harness.load()
        cls.getcpu = cls.library.kernel_user_getcpu
        cls.getcpu.argtypes = [ctypes.c_uint64, ctypes.c_uint64]
        cls.getcpu.restype = ctypes.c_int64

    def test_null_output_pointers_are_accepted(self):
        self.assertEqual(self.getcpu(0, 0), 0)


class RustGetrandomSyscallTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.library = rust_harness.load()
        cls.fill = cls.library.kernel_user_getrandom_fill
        cls.fill.argtypes = [ctypes.c_void_p, ctypes.c_uint64]
        cls.fill.restype = ctypes.c_int64
        cls.rdrand_supported = cls.library.kernel_user_getrandom_rdrand_supported
        cls.rdrand_supported.argtypes = []
        cls.rdrand_supported.restype = ctypes.c_uint32
        cls.has_rdrand = bool(cls.rdrand_supported())

    def test_zero_count_accepts_a_null_buffer(self):
        self.assertEqual(self.fill(None, 0), 0)

    def test_nonzero_count_rejects_a_null_buffer(self):
        self.assertEqual(self.fill(None, 1), -14)

    def test_generates_random_bytes_and_caps_the_short_read_at_4096(self):
        if not self.has_rdrand:
            self.skipTest("host CPU does not advertise RDRAND")
        storage = (ctypes.c_ubyte * 4097)(*([0xA5] * 4097))
        output = ctypes.cast(storage, ctypes.c_void_p)
        self.assertEqual(self.fill(output, 4097), 4096)
        self.assertEqual(bytes(storage)[4096], 0xA5)
        self.assertNotEqual(bytes(storage)[:4096], bytes([0xA5]) * 4096)


class RustSchedPriorityRangeTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.library = rust_harness.load()
        cls.priority_range = cls.library.kernel_user_sched_priority_range
        cls.priority_range.argtypes = [ctypes.c_uint64, ctypes.c_uint64]
        cls.priority_range.restype = ctypes.c_int64

    def test_non_realtime_policies_have_zero_priority_bounds(self):
        for operation in (146, 147):
            for policy in (0, 3, 5):
                with self.subTest(operation=operation, policy=policy):
                    self.assertEqual(self.priority_range(operation, policy), 0)

    def test_fifo_and_round_robin_priority_bounds(self):
        for policy in (1, 2):
            with self.subTest(policy=policy):
                self.assertEqual(self.priority_range(147, policy), 1)
                self.assertEqual(self.priority_range(146, policy), 99)

    def test_rejects_unsupported_policies_without_truncating(self):
        for policy in (4, 6, 7, 1 << 32, (1 << 64) - 1):
            with self.subTest(policy=policy):
                self.assertEqual(self.priority_range(146, policy), -22)

    def test_rejects_unknown_operation(self):
        self.assertEqual(self.priority_range(999, 0), -22)


class RustSignalDispatchTests(_RustDispatchCase):
    def setUp(self):
        self.reset = self.library.kernel_user_process_reset
        self.reset.argtypes = []
        self.reset.restype = None
        self.reset()
        self.addCleanup(self.reset)

    def check_exit(self, nr, a, b, c, status):
        frame = _SyscallFrame(rax=nr, rdi=a, rsi=b, rdx=c, rip=0x401000, cs=0x23)
        expected = _SyscallFrame.from_buffer_copy(frame)
        expected.rdi = status
        self.assertEqual(self.dispatch(frame), 2)
        self.assertEqual(bytes(frame), bytes(expected))

    def test_probes_errors_and_termination_use_distinct_returns(self):
        for nr in (60, 231):
            self.check_exit(nr, 0x1234, 0, 0, 0x1234)
        self.assertEqual(self.syscall(62, 0, 0), 0)
        self.assertEqual(self.syscall(62, -1, 0), -3)
        self.assertEqual(self.syscall(200, 0, 0), -22)
        self.assertEqual(self.syscall(200, 1, 0), 0)
        self.assertEqual(self.syscall(234, 1, 1, 0), 0)
        self.assertEqual(self.syscall(234, 1, 2, 0), -3)
        self.assertEqual(self.syscall(234, 2, 1, 0), -3)
        self.assertEqual(self.syscall(234, 2, 2, 65), -22)
        self.assertEqual(self.syscall(62, 2, -1), -22)
        for sig in (17, 18, 19, 20, 21, 22, 23, 28):
            self.assertEqual(self.syscall(62, 1, sig), 0)
        self.check_exit(62, 0, 15, 0, 143)
        self.check_exit(200, 1, 9, 0, 137)
        self.check_exit(234, 1, 1, 64, 192)

    def test_installed_actions_and_failed_replacement(self):
        action = (ctypes.c_uint64 * 4)(1, 0, 0, 0)
        addr = ctypes.addressof(action)
        _install_user_plan(self, (addr, 32, 6))
        self.assertEqual(self.syscall(13, 10, addr, 0, 8), 0)
        self.assertEqual(self.syscall(234, 1, 1, 10), 0)
        action[0] = 0x401000
        self.assertEqual(self.syscall(13, 10, addr, addr + 1, 8), -14)
        self.assertEqual(self.syscall(62, 1, 10), 0)
        self.assertEqual(self.syscall(13, 10, addr, 0, 8), 0)
        self.assertEqual(self.syscall(62, 1, 10), -38)
        self.reset()
        self.check_exit(62, 1, 10, 0, 138)

    def test_pending_set_size_and_guard_bytes(self):
        out = (ctypes.c_uint8 * 10)(*[0xA5] * 10)
        addr = ctypes.addressof(out) + 1
        _install_user_plan(self, (addr, 8, 2))
        self.assertEqual(self.syscall(127, 0, 0), 0)
        self.assertEqual(self.syscall(127, 0, 9), -22)
        self.assertEqual(self.syscall(127, addr + 1, 8), -14)
        self.assertEqual(list(out), [0xA5] * 10)
        self.assertEqual(self.syscall(127, addr, 7), 0)
        self.assertEqual(list(out), [0xA5] + [0] * 7 + [0xA5] * 2)

    def test_mask_and_altstack_reset_between_processes(self):
        words = (ctypes.c_uint64 * 4)(0x500000, 0, 8192, 0x40)
        addr = ctypes.addressof(words)
        _install_user_plan(self, (addr, 32, 6))
        self.assertEqual(self.syscall(131, addr, 0), 0)
        self.assertEqual(self.syscall(14, 2, addr + 24, 0, 8), 0)
        words[3] = 0
        self.assertEqual(self.syscall(14, 0, 0, addr + 24, 8), 0)
        self.assertEqual(words[3], 0x40)
        self.reset()
        self.assertEqual(self.syscall(131, 0, addr), 0)
        self.assertEqual(self.syscall(14, 0, 0, addr + 24, 8), 0)
        self.assertEqual(list(words), [0, 2, 0, 0])


class RustRtSigpendingTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.library = rust_harness.load()
        cls.clear_pending = cls.library.kernel_user_rt_sigpending_zero
        cls.clear_pending.argtypes = [ctypes.c_void_p, ctypes.c_uint64]
        cls.clear_pending.restype = ctypes.c_int64

    def test_clears_only_the_requested_unaligned_signal_set(self):
        storage = (ctypes.c_ubyte * 10)(*([0xA5] * 10))
        output = ctypes.cast(ctypes.byref(storage, 1), ctypes.c_void_p)
        self.assertEqual(self.clear_pending(output, 8), 0)
        self.assertEqual(bytes(storage), bytes([0xA5] + [0] * 8 + [0xA5]))

    def test_zero_length_accepts_a_null_pointer(self):
        self.assertEqual(self.clear_pending(None, 0), 0)

    def test_rejects_oversized_set_before_pointer_validation(self):
        self.assertEqual(self.clear_pending(None, 9), -22)

    def test_rejects_null_nonempty_signal_set(self):
        self.assertEqual(self.clear_pending(None, 1), -14)


class RustGetitimerTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.library = rust_harness.load()
        cls.getitimer = cls.library.kernel_user_getitimer
        cls.getitimer.argtypes = [ctypes.c_uint64, ctypes.c_uint64]
        cls.getitimer.restype = ctypes.c_int64

    def test_rejects_invalid_selectors_before_output_validation(self):
        for which in (3, 1 << 32, (1 << 64) - 1):
            with self.subTest(which=which):
                self.assertEqual(self.getitimer(which, 0), -22)


class RustSigaltstackTests(unittest.TestCase):
    class StackT(ctypes.Structure):
        _fields_ = [
            ("sp", ctypes.c_uint64),
            ("flags", ctypes.c_uint32),
            ("reserved", ctypes.c_uint32),
            ("size", ctypes.c_uint64),
        ]

    @classmethod
    def setUpClass(cls):
        cls.library = rust_harness.load()
        cls.sigaltstack = cls.library.kernel_user_sigaltstack_host
        cls.sigaltstack.argtypes = [ctypes.c_uint64, ctypes.c_uint64]
        cls.sigaltstack.restype = ctypes.c_int64

    def setUp(self):
        disabled = self.StackT(0, 2, 0, 0)
        self.assertEqual(self.sigaltstack(ctypes.addressof(disabled), 0), 0)

    def test_enable_readback_and_disable(self):
        requested = self.StackT(0x123456789ABCDEF0, 0, 0, 2048)
        previous = self.StackT()
        self.assertEqual(self.sigaltstack(ctypes.addressof(requested), ctypes.addressof(previous)), 0)
        self.assertEqual((previous.sp, previous.flags, previous.reserved, previous.size), (0, 2, 0, 0))
        current = self.StackT()
        self.assertEqual(self.sigaltstack(0, ctypes.addressof(current)), 0)
        self.assertEqual((current.sp, current.flags, current.reserved, current.size),
                         (requested.sp, 0, 0, requested.size))
        disabled = self.StackT(0, 2, 0, 0)
        self.assertEqual(self.sigaltstack(ctypes.addressof(disabled), 0), 0)
        current = self.StackT()
        self.assertEqual(self.sigaltstack(0, ctypes.addressof(current)), 0)
        self.assertEqual((current.sp, current.flags, current.reserved, current.size), (0, 2, 0, 0))

    def test_input_and_output_may_alias(self):
        same = self.StackT(0xFEDCBA9876543210, 0, 0, 4096)
        self.assertEqual(self.sigaltstack(ctypes.addressof(same), ctypes.addressof(same)), 0)
        self.assertEqual((same.sp, same.flags, same.reserved, same.size), (0, 2, 0, 0))
        current = self.StackT()
        self.assertEqual(self.sigaltstack(0, ctypes.addressof(current)), 0)
        self.assertEqual((current.sp, current.flags, current.reserved, current.size),
                         (0xFEDCBA9876543210, 0, 0, 4096))

    def test_rejects_invalid_flags_and_small_stack_without_changing_state(self):
        requested = self.StackT(0x1111222233334444, 0, 0, 2048)
        self.assertEqual(self.sigaltstack(ctypes.addressof(requested), 0), 0)
        invalid_flags = self.StackT(0x5555, 1, 0, 4096)
        self.assertEqual(self.sigaltstack(ctypes.addressof(invalid_flags), 0), -22)
        too_small = self.StackT(0x6666, 0, 0, 2047)
        self.assertEqual(self.sigaltstack(ctypes.addressof(too_small), 0), -12)
        current = self.StackT()
        self.assertEqual(self.sigaltstack(0, ctypes.addressof(current)), 0)
        self.assertEqual((current.sp, current.flags, current.reserved, current.size),
                         (requested.sp, 0, 0, requested.size))


class RustSetTidAddressTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.library = rust_harness.load()
        cls.set_tid_address = cls.library.kernel_user_set_tid_address
        cls.set_tid_address.argtypes = [ctypes.c_uint64]
        cls.set_tid_address.restype = ctypes.c_uint64
        cls.clear_child_tid = cls.library.kernel_user_clear_child_tid_value
        cls.clear_child_tid.argtypes = []
        cls.clear_child_tid.restype = ctypes.c_uint64

    def test_stores_full_width_clear_child_tid_pointer_and_returns_tid(self):
        for address in (0, 0x123456789ABCDEF0, (1 << 64) - 1):
            with self.subTest(address=address):
                self.assertEqual(self.set_tid_address(address), 1)
                self.assertEqual(self.clear_child_tid(), address)


class RustRobustListTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.library = rust_harness.load()
        cls.set_robust_list = cls.library.kernel_user_set_robust_list
        cls.set_robust_list.argtypes = [ctypes.c_uint64, ctypes.c_uint64]
        cls.set_robust_list.restype = ctypes.c_int64
        cls.head = cls.library.kernel_user_robust_list_head_value
        cls.head.argtypes = []
        cls.head.restype = ctypes.c_uint64
        cls.get_robust_list = cls.library.kernel_user_get_robust_list
        cls.get_robust_list.argtypes = [
            ctypes.c_uint32, ctypes.c_uint64, ctypes.c_uint64
        ]
        cls.get_robust_list.restype = ctypes.c_int64

    def test_set_robust_list_requires_exact_abi_size_and_stores_full_pointer(self):
        for address in (0, 0x123456789ABCDEF0, (1 << 64) - 1):
            self.assertEqual(self.set_robust_list(address, 24), 0)
            self.assertEqual(self.head(), address)
        previous = self.head()
        for size in (0, 23, 25, 1 << 32, (1 << 64) - 1):
            with self.subTest(size=size):
                self.assertEqual(self.set_robust_list(0xAABBCCDDEEFF0011, size), -22)
                self.assertEqual(self.head(), previous)

    def test_get_robust_list_rejects_other_pids_before_output_checks(self):
        for pid in (2, 0xFFFFFFFF):
            with self.subTest(pid=pid):
                self.assertEqual(self.get_robust_list(pid, 0, 0), -3)


class RustSleepSyscallTests(unittest.TestCase):
    class Timespec(ctypes.Structure):
        _fields_ = [("seconds", ctypes.c_uint64), ("nanoseconds", ctypes.c_uint64)]

    @classmethod
    def setUpClass(cls):
        cls.library = rust_harness.load()
        cls.nanosleep = cls.library.kernel_user_nanosleep_host
        cls.nanosleep.argtypes = [ctypes.c_uint64, ctypes.c_uint64]
        cls.nanosleep.restype = ctypes.c_int64
        cls.clock_nanosleep = cls.library.kernel_user_clock_nanosleep_host
        cls.clock_nanosleep.argtypes = [ctypes.c_uint64] * 6
        cls.clock_nanosleep.restype = ctypes.c_int64

    def test_relative_nanosleep_accepts_zero_duration(self):
        request = self.Timespec(0, 0)
        self.assertEqual(self.nanosleep(ctypes.addressof(request), 1_000_000_000), 0)

    def test_clock_nanosleep_accepts_relative_and_past_absolute_deadlines(self):
        relative = self.Timespec(0, 0)
        self.assertEqual(
            self.clock_nanosleep(1, 0, ctypes.addressof(relative), 0,
                                 1_000_000_000, 1_700_000_000),
            0,
        )
        past_realtime = self.Timespec(1_699_999_999, 999_999_999)
        self.assertEqual(
            self.clock_nanosleep(0, 1, ctypes.addressof(past_realtime), 0,
                                 1_000_000_000, 1_700_000_000),
            0,
        )

    def test_rejects_invalid_clock_flags_timespec_and_rate(self):
        request = self.Timespec(0, 0)
        pointer = ctypes.addressof(request)
        self.assertEqual(self.clock_nanosleep(2, 0, 0, 0, 1_000_000_000, 0), -22)
        self.assertEqual(self.clock_nanosleep(1, 2, 0, 0, 1_000_000_000, 0), -22)
        self.assertEqual(self.nanosleep(0, 1_000_000_000), -14)
        invalid_nsec = self.Timespec(0, 1_000_000_000)
        self.assertEqual(self.nanosleep(ctypes.addressof(invalid_nsec), 1_000_000_000), -22)
        self.assertEqual(self.nanosleep(pointer, 0), -22)


class RustSignalActionMaskTests(unittest.TestCase):
    class SigAction(ctypes.Structure):
        _fields_ = [
            ("handler", ctypes.c_uint64),
            ("flags", ctypes.c_uint64),
            ("restorer", ctypes.c_uint64),
            ("mask", ctypes.c_uint64),
        ]

    @classmethod
    def setUpClass(cls):
        cls.library = rust_harness.load()
        cls.reset = cls.library.kernel_user_signal_state_reset
        cls.reset.argtypes = []
        cls.reset.restype = None
        cls.rt_sigaction = cls.library.kernel_user_rt_sigaction_host
        cls.rt_sigaction.argtypes = [ctypes.c_uint64] * 4
        cls.rt_sigaction.restype = ctypes.c_int64
        cls.rt_sigprocmask = cls.library.kernel_user_rt_sigprocmask_host
        cls.rt_sigprocmask.argtypes = [ctypes.c_uint64] * 4
        cls.rt_sigprocmask.restype = ctypes.c_int64
        cls.signal_handler = cls.library.kernel_user_signal_handler
        cls.signal_handler.argtypes = [ctypes.c_uint64]
        cls.signal_handler.restype = ctypes.c_uint64

    def setUp(self):
        self.reset()

    def test_sigaction_installs_and_reads_back_the_complete_record(self):
        requested = self.SigAction(0x401000, 0x04000000, 0x402000, 0x12345678)
        previous = self.SigAction(1, 1, 1, 1)
        self.assertEqual(
            self.rt_sigaction(2, ctypes.addressof(requested),
                              ctypes.addressof(previous), 8), 0
        )
        self.assertEqual(
            (previous.handler, previous.flags, previous.restorer, previous.mask),
            (0, 0, 0, 0),
        )
        self.assertEqual(self.signal_handler(2), requested.handler)

        observed = self.SigAction()
        self.assertEqual(self.rt_sigaction(2, 0, ctypes.addressof(observed), 8), 0)
        self.assertEqual(
            (observed.handler, observed.flags, observed.restorer, observed.mask),
            (requested.handler, requested.flags, requested.restorer, requested.mask),
        )

    def test_sigaction_snapshots_input_when_input_and_output_alias(self):
        shared = self.SigAction(0x123456789ABCDEF0, 0x55, 0xFEDCBA9876543210, 0xAA)
        pointer = ctypes.addressof(shared)
        self.assertEqual(self.rt_sigaction(13, pointer, pointer, 8), 0)
        self.assertEqual(
            (shared.handler, shared.flags, shared.restorer, shared.mask), (0, 0, 0, 0)
        )
        self.assertEqual(self.signal_handler(13), 0x123456789ABCDEF0)

    def test_sigaction_rejects_invalid_signals_sizes_and_unmodifiable_actions(self):
        requested = self.SigAction(0x401000, 0, 0, 0)
        pointer = ctypes.addressof(requested)
        for signum in (0, 65, 1 << 32, (1 << 64) - 1):
            with self.subTest(signum=signum):
                self.assertEqual(self.rt_sigaction(signum, 0, 0, 8), -22)
        self.assertEqual(self.rt_sigaction(2, 0, 0, 4), -22)
        self.assertEqual(self.rt_sigaction(9, pointer, 0, 8), -22)
        self.assertEqual(self.rt_sigaction(19, pointer, 0, 8), -22)
        old = self.SigAction()
        self.assertEqual(self.rt_sigaction(9, 0, ctypes.addressof(old), 8), 0)

    def test_sigprocmask_blocks_unblocks_and_filters_sigkill_and_sigstop(self):
        requested = ctypes.c_uint64((1 << 1) | (1 << 8) | (1 << 18))
        previous = ctypes.c_uint64(0xFFFFFFFFFFFFFFFF)
        self.assertEqual(
            self.rt_sigprocmask(2, ctypes.addressof(requested),
                                ctypes.addressof(previous), 8), 0
        )
        self.assertEqual(previous.value, 0)

        current = ctypes.c_uint64()
        # A NULL set queries the old mask; the how argument is then ignored.
        self.assertEqual(self.rt_sigprocmask(99, 0, ctypes.addressof(current), 8), 0)
        self.assertEqual(current.value, 1 << 1)

        block = ctypes.c_uint64(1 << 3)
        previous = ctypes.c_uint64()
        self.assertEqual(
            self.rt_sigprocmask(0, ctypes.addressof(block),
                                ctypes.addressof(previous), 8), 0
        )
        self.assertEqual(previous.value, 1 << 1)

        unblock = ctypes.c_uint64(1 << 1)
        self.assertEqual(self.rt_sigprocmask(1, ctypes.addressof(unblock), 0, 8), 0)
        self.assertEqual(
            self.rt_sigprocmask(99, 0, ctypes.addressof(current), 8), 0
        )
        self.assertEqual(current.value, 1 << 3)

    def test_sigprocmask_snapshots_aliased_set_before_old_mask_copyout(self):
        initial = ctypes.c_uint64(1 << 2)
        self.assertEqual(self.rt_sigprocmask(2, ctypes.addressof(initial), 0, 8), 0)
        shared = ctypes.c_uint64(1 << 7)
        pointer = ctypes.addressof(shared)
        self.assertEqual(self.rt_sigprocmask(2, pointer, pointer, 8), 0)
        self.assertEqual(shared.value, 1 << 2)
        current = ctypes.c_uint64()
        self.assertEqual(self.rt_sigprocmask(99, 0, ctypes.addressof(current), 8), 0)
        self.assertEqual(current.value, 1 << 7)

    def test_sigprocmask_rejects_bad_size_and_how_only_when_set_is_present(self):
        requested = ctypes.c_uint64(1)
        self.assertEqual(self.rt_sigprocmask(0, ctypes.addressof(requested), 0, 4), -22)
        self.assertEqual(self.rt_sigprocmask(3, ctypes.addressof(requested), 0, 8), -22)
        self.assertEqual(self.rt_sigprocmask(99, 0, 0, 8), 0)


class RustCredentialUpdateTests(unittest.TestCase):
    ALL_CAPABILITIES = 0x1FFFFFFFFF
    CAP_SETGID = 1 << 6
    CAP_SETUID = 1 << 7

    @classmethod
    def setUpClass(cls):
        cls.library = rust_harness.load()
        cls.setfsid = cls.library.kernel_user_setfsid
        cls.setfsid.argtypes = [ctypes.c_uint64, ctypes.c_uint64]
        cls.setfsid.restype = ctypes.c_int64
        cls.setreid = cls.library.kernel_user_setreid
        cls.setreid.argtypes = [ctypes.c_uint64, ctypes.c_uint64, ctypes.c_uint64]
        cls.setreid.restype = ctypes.c_int64
        cls.setresid = cls.library.kernel_user_setresid
        cls.setresid.argtypes = [ctypes.c_uint64] * 4
        cls.setresid.restype = ctypes.c_int64
        cls.setid = cls.library.kernel_user_setid
        cls.setid.argtypes = [ctypes.c_uint64, ctypes.c_uint64]
        cls.setid.restype = ctypes.c_int64
        cls.ids = (ctypes.c_uint32 * 6).in_dll(cls.library, "kernel_user_ids")
        cls.fsids = (ctypes.c_uint32 * 2).in_dll(cls.library, "kernel_user_fsids")
        cls.effective = ctypes.c_uint64.in_dll(cls.library, "kernel_user_test_effective_caps")
        cls.permitted = ctypes.c_uint64.in_dll(cls.library, "kernel_user_test_permitted_caps")
        cls.keepcaps = ctypes.c_uint8.in_dll(cls.library, "kernel_user_keepcaps")

    def setUp(self):
        self.ids[:] = (0, 0, 0, 0, 0, 0)
        self.fsids[:] = (0, 0)
        self.effective.value = self.ALL_CAPABILITIES
        self.permitted.value = self.ALL_CAPABILITIES
        self.keepcaps.value = 0

    def test_setuid_and_setgid_privileged_and_unprivileged_rules(self):
        self.assertEqual(self.setid(105, 1000), 0)
        self.assertEqual(tuple(self.ids[:3]), (1000, 1000, 1000))
        self.assertEqual(self.fsids[0], 1000)
        self.assertEqual((self.effective.value, self.permitted.value), (0, 0))
        before = tuple(self.ids[:])
        self.assertEqual(self.setid(105, 0), -1)
        self.assertEqual(tuple(self.ids[:]), before)

        self.effective.value = self.CAP_SETGID
        self.permitted.value = self.ALL_CAPABILITIES
        self.assertEqual(self.setid(106, 2000), 0)
        self.assertEqual(tuple(self.ids[3:]), (2000, 2000, 2000))
        self.assertEqual(self.fsids[1], 2000)
        self.assertEqual(self.permitted.value, self.ALL_CAPABILITIES)

    def test_setuid_keepcaps_preserves_permitted_but_drops_effective(self):
        self.keepcaps.value = 1
        self.assertEqual(self.setid(105, 1000), 0)
        self.assertEqual(tuple(self.ids[:3]), (1000, 1000, 1000))
        self.assertEqual(self.effective.value, 0)
        self.assertEqual(self.permitted.value, self.ALL_CAPABILITIES)
        self.assertEqual(self.keepcaps.value, 1)

    def test_setreuid_saved_id_rules_and_unprivileged_validation(self):
        self.ids[:] = (10, 11, 12, 20, 21, 22)
        self.fsids[:] = (11, 21)
        self.effective.value = 0
        self.permitted.value = 0
        self.assertEqual(self.setreid(113, 11, 0xFFFFFFFF), 0)
        self.assertEqual(tuple(self.ids[:3]), (11, 11, 11))
        self.assertEqual(self.fsids[0], 11)
        before = tuple(self.ids[:])
        self.assertEqual(self.setreid(113, 13, 0xFFFFFFFF), -1)
        self.assertEqual(tuple(self.ids[:]), before)
        self.assertEqual(self.setreid(114, 0xFFFFFFFF, 22), 0)
        self.assertEqual(tuple(self.ids[3:]), (20, 22, 22))
        self.assertEqual(self.fsids[1], 22)

    def test_setresuid_and_setresgid_validate_before_mutation(self):
        self.ids[:] = (10, 11, 12, 20, 21, 22)
        self.fsids[:] = (11, 21)
        self.effective.value = 0
        self.permitted.value = 0
        self.assertEqual(self.setresid(117, 12, 10, 0xFFFFFFFF), 0)
        self.assertEqual(tuple(self.ids[:3]), (12, 10, 12))
        self.assertEqual(self.fsids[0], 10)
        old_ids = tuple(self.ids[:])
        old_fsids = tuple(self.fsids[:])
        self.assertEqual(self.setresid(117, 12, 99, 0xFFFFFFFF), -1)
        self.assertEqual(tuple(self.ids[:]), old_ids)
        self.assertEqual(tuple(self.fsids[:]), old_fsids)
        self.assertEqual(self.setresid(119, 22, 20, 0xFFFFFFFF), 0)
        self.assertEqual(tuple(self.ids[3:]), (22, 20, 22))
        self.assertEqual(self.fsids[1], 20)

    def test_setfsuid_and_setfsgid_return_old_value_and_validate_candidates(self):
        self.ids[:] = (1000, 1001, 1002, 2000, 2001, 2002)
        self.fsids[:] = (3000, 4000)
        self.effective.value = 0
        self.permitted.value = 0
        self.assertEqual(self.setfsid(122, 1002), 3000)
        self.assertEqual(self.fsids[0], 1002)
        self.assertEqual(self.setfsid(122, 5000), 1002)
        self.assertEqual(self.fsids[0], 1002)
        self.assertEqual(self.setfsid(123, 2002), 4000)
        self.assertEqual(self.fsids[1], 2002)
        self.assertEqual(self.setfsid(123, 6000), 2002)
        self.assertEqual(self.fsids[1], 2002)

    def test_setfsid_capabilities_sentinel_and_argument_truncation(self):
        self.ids[:] = (1, 2, 3, 4, 5, 6)
        self.fsids[:] = (7, 8)
        self.effective.value = self.CAP_SETUID
        self.permitted.value = self.ALL_CAPABILITIES
        self.assertEqual(self.setfsid(122, (1 << 32) | 9000), 7)
        self.assertEqual(self.fsids[0], 9000)
        self.assertEqual(self.setfsid(122, 0xFFFFFFFF), 9000)
        self.effective.value = self.CAP_SETGID
        self.assertEqual(self.setfsid(123, 9001), 8)
        self.assertEqual(self.fsids[1], 9001)

    def test_all_minus_one_forms_are_no_ops_and_setuid_minus_one_is_einval(self):
        self.ids[:] = (10, 11, 12, 20, 21, 22)
        self.fsids[:] = (13, 23)
        self.effective.value = 0
        self.permitted.value = 0
        before = (tuple(self.ids[:]), tuple(self.fsids[:]))
        self.assertEqual(self.setreid(113, 0xFFFFFFFF, 0xFFFFFFFF), 0)
        self.assertEqual(self.setresid(119, 0xFFFFFFFF, 0xFFFFFFFF, 0xFFFFFFFF), 0)
        self.assertEqual(self.setid(105, 0xFFFFFFFF), -22)
        self.assertEqual((tuple(self.ids[:]), tuple(self.fsids[:])), before)


class RustRseqSyscallTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.library = rust_harness.load()
        cls.rseq = cls.library.kernel_user_rseq_host
        cls.rseq.argtypes = [ctypes.c_uint64] * 5
        cls.rseq.restype = ctypes.c_int64
        cls.reset = cls.library.kernel_user_rseq_reset
        cls.reset.argtypes = []
        cls.reset.restype = None

    def setUp(self):
        self.reset()
        self.storage = ctypes.create_string_buffer(128)
        self.pointer = (ctypes.addressof(self.storage) + 31) & ~31
        ctypes.memset(self.pointer, 0xA5, 64)

    def test_register_duplicate_mismatch_and_unregister(self):
        self.assertEqual(self.rseq(self.pointer, 32, 0, 5, 1), 0)
        self.assertEqual(ctypes.string_at(self.pointer, 8), bytes(8))
        self.assertEqual(self.rseq(self.pointer, 32, 0, 5, 1), -16)
        self.assertEqual(self.rseq(self.pointer + 32, 32, 0, 5, 1), -22)
        self.assertEqual(self.rseq(self.pointer, 32, 0, 6, 1), -1)
        self.assertEqual(self.rseq(self.pointer, 32, 1, 6, 1), -1)
        self.assertEqual(self.rseq(self.pointer, 32, 1, 5, 1), 0)
        self.assertEqual(self.rseq(self.pointer, 32, 1, 5, 1), -22)

    def test_registration_validates_flags_length_pointer_alignment_and_range(self):
        self.assertEqual(self.rseq(0, 32, 0, 5, 1), -22)
        self.assertEqual(self.rseq(self.pointer + 1, 32, 0, 5, 1), -22)
        self.assertEqual(self.rseq(self.pointer, 31, 0, 5, 1), -22)
        self.assertEqual(self.rseq(self.pointer, 32, 2, 5, 1), -22)
        self.assertEqual(self.rseq(self.pointer, 32, 0, 5, 0), -14)
        self.assertEqual(self.rseq(self.pointer, 32, 0, 5, 1), 0)

    def test_syscall_arguments_retain_the_original_32_bit_truncation(self):
        self.assertEqual(
            self.rseq(self.pointer, (1 << 32) | 32, 1 << 32, (1 << 32) | 5, 1),
            0,
        )
        self.assertEqual(
            self.rseq(self.pointer, 32, (1 << 32) | 1, (1 << 32) | 5, 1),
            0,
        )


class RustFutexTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.library = rust_harness.load()
        cls.futex = cls.library.kernel_user_futex_host
        cls.futex.argtypes = [ctypes.c_uint64, ctypes.c_uint64, ctypes.c_uint64]
        cls.futex.restype = ctypes.c_int64

    def test_wake_returns_zero_and_enforces_alignment(self):
        word = ctypes.c_uint32(7)
        address = ctypes.addressof(word)
        self.assertEqual(self.futex(address, 1 | 128, 0), 0)
        self.assertEqual(self.futex(address, 1, 0), 0)
        self.assertEqual(self.futex(address + 1, 1 | 128, 0), -22)

    def test_wait_returns_eagain_for_mismatch_and_etimedout_for_match(self):
        word = ctypes.c_uint32(0x12345678)
        address = ctypes.addressof(word)
        self.assertEqual(self.futex(address, 0 | 128, 0x87654321), -11)
        self.assertEqual(self.futex(address, 0 | 128, 0x12345678), -110)

    def test_rejects_unaligned_wait_and_unknown_commands(self):
        word = ctypes.c_uint32(0)
        address = ctypes.addressof(word)
        self.assertEqual(self.futex(address + 1, 0, 0), -22)
        self.assertEqual(self.futex(address, 2, 0), -38)


class RustPersonalitySyscallTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.library = rust_harness.load()
        cls.personality = cls.library.kernel_user_personality
        cls.personality.argtypes = [ctypes.c_uint64]
        cls.personality.restype = ctypes.c_uint64
        cls.reset = cls.library.kernel_user_personality_reset
        cls.reset.argtypes = []
        cls.reset.restype = None

    def setUp(self):
        self.reset()

    def test_default_query_set_and_previous_value_return(self):
        self.assertEqual(self.personality(0xFFFFFFFF), 0)
        self.assertEqual(self.personality(0x0040000), 0)
        self.assertEqual(self.personality(0xFFFFFFFF), 0x0040000)
        self.assertEqual(self.personality(0), 0x0040000)
        self.assertEqual(self.personality(0xFFFFFFFF), 0)

    def test_all_ones_and_full_width_arguments_use_the_32_bit_persona(self):
        self.assertEqual(self.personality((1 << 32) | 0x1234), 0)
        self.assertEqual(self.personality(0xFFFFFFFF), 0x1234)
        self.assertEqual(self.personality((1 << 64) - 1), 0x1234)
        self.assertEqual(self.personality((1 << 32) | 0xFFFFFFFF), 0x1234)
        self.assertEqual(self.personality(0xFFFFFFFF), 0x1234)


class RustRlimitTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.library = rust_harness.load()
        cls.getrlimit = cls.library.kernel_user_getrlimit_host
        cls.getrlimit.argtypes = [ctypes.c_uint64] * 4
        cls.getrlimit.restype = ctypes.c_int64
        cls.prlimit64 = cls.library.kernel_user_prlimit64_host
        cls.prlimit64.argtypes = [ctypes.c_uint64] * 5
        cls.prlimit64.restype = ctypes.c_int64

    def test_getrlimit_returns_fixed_stack_nofile_and_infinite_limits(self):
        stack = (ctypes.c_uint64 * 2)()
        self.assertEqual(self.getrlimit(97, 3, ctypes.addressof(stack), 0x8000), 0)
        self.assertEqual(tuple(stack), (0x8000, 0x8000))

        nofile = (ctypes.c_uint64 * 2)()
        self.assertEqual(self.getrlimit(97, 7, ctypes.addressof(nofile), 0x8000), 0)
        self.assertEqual(tuple(nofile), (1024, 1024))

        unlimited = (ctypes.c_uint64 * 2)()
        self.assertEqual(self.getrlimit(97, 0, ctypes.addressof(unlimited), 0x8000), 0)
        self.assertEqual(tuple(unlimited), ((1 << 64) - 1, (1 << 64) - 1))

    def test_getrlimit_checks_resource_before_setrlimit_permission(self):
        self.assertEqual(self.getrlimit(160, 16, 0, 0x8000), -22)
        self.assertEqual(self.getrlimit(160, 3, 0, 0x8000), -1)
        self.assertEqual(self.getrlimit(97, 16, 0, 0x8000), -22)
        self.assertEqual(self.getrlimit(97, 3, 0, 0x8000), -14)

    def test_prlimit64_validates_pid_resource_and_rejects_updates(self):
        output = (ctypes.c_uint64 * 2)()
        self.assertEqual(self.prlimit64(2, 3, 0, ctypes.addressof(output), 0x9000), -3)
        self.assertEqual(self.prlimit64(1, 16, 0, ctypes.addressof(output), 0x9000), -22)
        self.assertEqual(self.prlimit64(1, 3, 0x1000, 0, 0x9000), -1)
        self.assertEqual(self.prlimit64(0, 3, 0, 0, 0x9000), 0)
        self.assertEqual(self.prlimit64(0, 3, 0, ctypes.addressof(output), 0x9000), 0)
        self.assertEqual(tuple(output), (0x9000, 0x9000))
        self.assertEqual(self.prlimit64(0, 3, 0, 0, 0x9000), 0)


class RustFilesystemSyncTests(unittest.TestCase):
    FD_EXT4_DIR = 0x04
    FD_EXT4_READ = 0x08
    FD_PIPE_READ = 0x10
    FD_PIPE_WRITE = 0x20
    FD_EVENTFD = 0x40

    @classmethod
    def setUpClass(cls):
        cls.library = rust_harness.load()
        cls.fd_state = cls.library.kernel_user_fd_state_impl
        cls.fd_state.argtypes = [ctypes.c_uint64]
        cls.fd_state.restype = ctypes.c_uint32
        cls.fd_store = cls.library.kernel_user_fd_store_impl
        cls.fd_store.argtypes = [ctypes.c_uint64, ctypes.c_uint32]
        cls.fd_store.restype = None
        cls.fsync = cls.library.kernel_user_fsync_validate
        cls.fsync.argtypes = [ctypes.c_uint64]
        cls.fsync.restype = ctypes.c_int64
        cls.syncfs = cls.library.kernel_user_syncfs_validate
        cls.syncfs.argtypes = [ctypes.c_uint64]
        cls.syncfs.restype = ctypes.c_int64

    def setUp(self):
        self.fd = 1000
        self.original_state = self.fd_state(self.fd)

    def tearDown(self):
        self.fd_store(self.fd, self.original_state)

    def set_state(self, state):
        self.fd_store(self.fd, state)

    def test_fsync_and_fdatasync_accept_only_ext4_files_and_directories(self):
        for state in (self.FD_EXT4_READ, self.FD_EXT4_DIR, 0x88, 0x84, 0x8F, 0x87):
            with self.subTest(state=state):
                self.set_state(state)
                self.assertEqual(self.fsync(self.fd), 0)
                self.assertEqual(self.fsync((1 << 32) | self.fd), 0)
        for state in (1, self.FD_EVENTFD, self.FD_PIPE_READ, self.FD_PIPE_WRITE, 2):
            with self.subTest(state=state):
                self.set_state(state)
                self.assertEqual(self.fsync(self.fd), -22)
        self.set_state(0)
        self.assertEqual(self.fsync(self.fd), -9)

    def test_non_file_slot_indices_do_not_turn_into_directory_fds(self):
        for kind in (self.FD_PIPE_READ, self.FD_PIPE_WRITE, self.FD_EVENTFD):
            for index in range(8):
                with self.subTest(kind=kind, index=index):
                    self.set_state(kind | index | 0x80)
                    self.assertEqual(self.fsync(self.fd), -22)
                    self.assertEqual(self.syncfs(self.fd), 0)

    def test_syncfs_accepts_any_open_descriptor_but_rejects_closed_fds(self):
        for state in (1, self.FD_EXT4_READ, self.FD_EXT4_DIR,
                      self.FD_EVENTFD, self.FD_PIPE_READ, self.FD_PIPE_WRITE):
            with self.subTest(state=state):
                self.set_state(state)
                self.assertEqual(self.syncfs(self.fd), 0)
                self.assertEqual(self.syncfs((1 << 32) | self.fd), 0)
        self.set_state(0)
        self.assertEqual(self.syncfs(self.fd), -9)


class RustFcntlDescriptorFlagTests(unittest.TestCase):
    FD_EXT4_READ = 0x08
    FD_EXT4_DIR = 0x04
    FD_CLOEXEC_STATE = 0x80

    @classmethod
    def setUpClass(cls):
        cls.library = rust_harness.load()
        cls.fd_state = cls.library.kernel_user_fd_state_impl
        cls.fd_state.argtypes = [ctypes.c_uint64]
        cls.fd_state.restype = ctypes.c_uint32
        cls.fd_store = cls.library.kernel_user_fd_store_impl
        cls.fd_store.argtypes = [ctypes.c_uint64, ctypes.c_uint32]
        cls.fd_store.restype = None
        cls.getfd = cls.library.kernel_user_fcntl_getfd
        cls.getfd.argtypes = [ctypes.c_uint64]
        cls.getfd.restype = ctypes.c_int64
        cls.setfd = cls.library.kernel_user_fcntl_setfd
        cls.setfd.argtypes = [ctypes.c_uint64, ctypes.c_uint64]
        cls.setfd.restype = ctypes.c_int64

    def setUp(self):
        self.fd = 1000
        self.original_state = self.fd_state(self.fd)
        self.fd_store(self.fd, self.FD_EXT4_READ)

    def tearDown(self):
        self.fd_store(self.fd, self.original_state)

    def test_getfd_and_setfd_toggle_close_on_exec(self):
        self.assertEqual(self.getfd(self.fd), 0)
        self.assertEqual(self.setfd(self.fd, 1), 0)
        self.assertEqual(self.fd_state(self.fd), self.FD_EXT4_READ | self.FD_CLOEXEC_STATE)
        self.assertEqual(self.getfd(self.fd), 1)
        self.assertEqual(self.setfd(self.fd, 0x100), 0)
        self.assertEqual(self.fd_state(self.fd), self.FD_EXT4_READ)
        self.assertEqual(self.getfd(self.fd), 0)
        self.assertEqual(self.setfd(self.fd, 0x101), 0)
        self.assertEqual(self.getfd(self.fd), 1)

    def test_descriptor_type_is_preserved_and_unsigned_int_fd_is_truncated(self):
        self.fd_store(self.fd, self.FD_EXT4_DIR)
        self.assertEqual(self.setfd((1 << 32) | self.fd, 1), 0)
        self.assertEqual(self.fd_state(self.fd), self.FD_EXT4_DIR | self.FD_CLOEXEC_STATE)
        self.assertEqual(self.getfd((1 << 32) | self.fd), 1)

    def test_closed_and_out_of_range_descriptors_return_ebadf(self):
        self.fd_store(self.fd, 0)
        self.assertEqual(self.getfd(self.fd), -9)
        self.assertEqual(self.setfd(self.fd, 1), -9)
        self.assertEqual(self.getfd(1024), -9)
        self.assertEqual(self.setfd(1024, 1), -9)


class RustGetrusageTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.library = rust_harness.load()
        cls.getrusage = cls.library.kernel_user_getrusage
        cls.getrusage.argtypes = [ctypes.c_int64, ctypes.c_uint64]
        cls.getrusage.restype = ctypes.c_int64

    def test_rejects_invalid_who_before_touching_usage_pointer(self):
        for who in (-2, 2, -(1 << 63), (1 << 63) - 1):
            with self.subTest(who=who):
                self.assertEqual(self.getrusage(who, 0), -22)


class RustRebootSyscallTests(unittest.TestCase):
    BOOT = 1 << 22
    MAGIC = 0xFEE1DEAD
    CAD_ON = 0x89ABCDEF

    @classmethod
    def setUpClass(cls):
        cls.library = rust_harness.load()
        cls.reboot = cls.library.kernel_user_reboot
        cls.reboot.argtypes = [ctypes.c_uint64, ctypes.c_uint32, ctypes.c_uint32,
                               ctypes.c_uint32, ctypes.POINTER(ctypes.c_uint8)]
        cls.reboot.restype = ctypes.c_int64

    def test_all_magic_variants_toggle_policy(self):
        cad = ctypes.c_uint8(0)
        for magic2 in (672274793, 85072278, 369367448, 537993216):
            for command, expected in ((self.CAD_ON, 1), (0, 0)):
                with self.subTest(magic2=magic2, command=command):
                    self.assertEqual(self.reboot(self.BOOT, self.MAGIC, magic2, command, cad), 0)
                    self.assertEqual(cad.value, expected)

    def test_capability_precedes_magic_and_errors_preserve_policy(self):
        cad = ctypes.c_uint8(1)
        for caps, first, second, error in (
            (1 << 21, 0, 0, -1),
            (0, self.MAGIC, 672274793, -1),
            (self.BOOT, 0, 672274793, -22),
            (self.BOOT, self.MAGIC, 0, -22),
        ):
            self.assertEqual(self.reboot(caps, first, second, 0, cad), error)
            self.assertEqual(cad.value, 1)

    def test_unsupported_commands_preserve_policy(self):
        cad = ctypes.c_uint8(1)
        for command in (0x01234567, 0xCDEF0123, 0x4321FEDC, 0xA1B2C3D4, 0xD000FCE2,
                        0x45584543, 0xFFFFFFFF):
            with self.subTest(command=command):
                expected = -22 if command in (0x45584543, 0xFFFFFFFF) else -38
                self.assertEqual(self.reboot(self.BOOT, self.MAGIC, 672274793, command, cad), expected)
                self.assertEqual(cad.value, 1)


class RustFlockSyscallTests(unittest.TestCase):
    FD = 40

    @classmethod
    def setUpClass(cls):
        cls.library = rust_harness.load()
        cls.flock = cls.library.kernel_user_flock
        cls.flock.argtypes = [ctypes.c_uint64, ctypes.c_uint64]
        cls.flock.restype = ctypes.c_int64
        cls.store = cls.library.kernel_user_fd_store
        cls.store.argtypes = [ctypes.c_uint64, ctypes.c_uint32]
        cls.store.restype = None

    def setUp(self):
        self.store(self.FD, 0)

    def test_open_descriptor_accepts_supported_operations_and_nonblocking(self):
        self.store(self.FD, 1)
        for operation in (1, 2, 8, 1 | 4, 2 | 4, 8 | 4):
            with self.subTest(operation=operation):
                self.assertEqual(self.flock(self.FD, operation), 0)

    def test_closed_descriptor_returns_ebadf_before_operation_validation(self):
        self.assertEqual(self.flock(self.FD, 0), -9)
        self.assertEqual(self.flock(self.FD, 1), -9)

    def test_unknown_or_combined_operations_return_einval(self):
        self.store(self.FD, 1)
        for operation in (0, 4, 3, 9, 16, 0xFFFFFFFF):
            with self.subTest(operation=operation):
                self.assertEqual(self.flock(self.FD, operation), -22)

    def test_fd_and_operation_keep_32_bit_syscall_truncation(self):
        self.store(self.FD, 1)
        self.assertEqual(self.flock((1 << 32) | self.FD, (1 << 32) | 2), 0)
        self.assertEqual(self.flock((1 << 32) | self.FD, (1 << 32) | 4), -22)

class RustFadviseReadaheadTests(unittest.TestCase):
    FD_EXT4_READ = 0x08
    FD_EXT4_DIR = 0x04
    FD_PIPE_READ = 0x10
    FD_PIPE_WRITE = 0x20
    FD_EVENTFD = 0x40

    @classmethod
    def setUpClass(cls):
        cls.library = rust_harness.load()
        cls.fd_state = cls.library.kernel_user_fd_state_impl
        cls.fd_state.argtypes = [ctypes.c_uint64]
        cls.fd_state.restype = ctypes.c_uint32
        cls.fd_store = cls.library.kernel_user_fd_store_impl
        cls.fd_store.argtypes = [ctypes.c_uint64, ctypes.c_uint32]
        cls.fd_store.restype = None
        cls.fadvise = cls.library.kernel_user_fadvise64
        cls.fadvise.argtypes = [ctypes.c_uint64, ctypes.c_int64, ctypes.c_int64, ctypes.c_uint64]
        cls.fadvise.restype = ctypes.c_int64
        cls.readahead = cls.library.kernel_user_readahead
        cls.readahead.argtypes = [ctypes.c_uint64, ctypes.c_int64, ctypes.c_int64]
        cls.readahead.restype = ctypes.c_int64

    def setUp(self):
        self.fd = 1000
        self.original_state = self.fd_state(self.fd)

    def tearDown(self):
        self.fd_store(self.fd, self.original_state)

    def test_fadvise_accepts_ext4_files_and_directories_and_truncates_advice(self):
        for state in (self.FD_EXT4_READ, self.FD_EXT4_DIR):
            self.fd_store(self.fd, state)
            for advice in range(6):
                self.assertEqual(self.fadvise(self.fd, 0, 4096, advice), 0)
        self.fd_store(self.fd, self.FD_EXT4_READ)
        self.assertEqual(self.fadvise(self.fd, 0, 0, (1 << 32) | 5), 0)

    def test_fadvise_errors_match_descriptor_range_and_advice_rules(self):
        self.fd_store(self.fd, 0)
        self.assertEqual(self.fadvise(self.fd, 0, 0, 0), -9)
        for state, expected in (
            (self.FD_EVENTFD, -22),
            (self.FD_PIPE_READ, -29),
            (self.FD_PIPE_WRITE, -29),
            (1, -22),
        ):
            self.fd_store(self.fd, state)
            self.assertEqual(self.fadvise(self.fd, 0, 0, 0), expected)
        self.fd_store(self.fd, self.FD_EXT4_READ)
        self.assertEqual(self.fadvise(self.fd, -1, 0, 0), -22)
        self.assertEqual(self.fadvise(self.fd, 0, -1, 0), -22)
        self.assertEqual(self.fadvise(self.fd, 0, 0, 6), -22)

    def test_readahead_accepts_only_ext4_regular_files(self):
        self.fd_store(self.fd, self.FD_EXT4_READ)
        self.assertEqual(self.readahead(self.fd, 0, 4096), 0)
        self.assertEqual(self.readahead((1 << 32) | self.fd, 0, 4096), 0)
        for state, expected in (
            (0, -9),
            (self.FD_PIPE_WRITE, -9),
            (self.FD_PIPE_READ, -22),
            (self.FD_EXT4_DIR, -22),
            (self.FD_EVENTFD, -22),
            (1, -22),
        ):
            self.fd_store(self.fd, state)
            self.assertEqual(self.readahead(self.fd, 0, 1), expected)
        self.fd_store(self.fd, self.FD_EXT4_READ)
        self.assertEqual(self.readahead(self.fd, -1, 0), -22)
        self.assertEqual(self.readahead(self.fd, 0, -1), -22)

if __name__ == "__main__":
    unittest.main(verbosity=2)
