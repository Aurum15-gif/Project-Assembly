#!/usr/bin/env python3
"""Exercise writev(2) through the syscall dispatcher in the native harness."""
from __future__ import annotations

import ctypes as c
import unittest

import rust_harness


FD_EXT4_READ = 0x08
FD_EXT4_DIR = 0x04
FD_PIPE_READ = 0x10
FD_PIPE_WRITE = 0x20
FD_EVENTFD = 0x40
EBADF = -9
EFAULT = -14
EINVAL = -22
EAGAIN = -11
IOV_MAX = 1024

LOAD_PLAN_BYTES = 848
PIPE_COUNT = 8
PIPE_SIZE = 16
PIPE_HEAD_OFFSET = 0
PIPE_COUNT_OFFSET = 4
PIPE_READERS_OFFSET = 8
PIPE_IN_USE_OFFSET = 11
SERIAL_CAPTURE_BYTES = 8192


class Iovec(c.Structure):
    _fields_ = [("base", c.c_uint64), ("length", c.c_uint64)]


class WritevSyscallTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        cls.library = rust_harness.load()
        cls.writev = cls.library.kernel_user_writev_host
        cls.writev.argtypes = (c.c_uint64, c.c_uint64, c.c_uint64)
        cls.writev.restype = c.c_int64
        cls.pwritev2_minus_one = cls.library.kernel_user_pwritev2_minus_one_host
        cls.pwritev2_minus_one.argtypes = (c.c_uint64, c.c_uint64, c.c_uint64, c.c_uint64)
        cls.pwritev2_minus_one.restype = c.c_int64
        cls.store_fd = cls.library.kernel_user_fd_store
        cls.store_fd.argtypes = (c.c_uint64, c.c_uint32)
        cls.store_fd.restype = None

    def record(self, ctype, name: str):
        value = ctype.in_dll(self.library, name)
        address = c.addressof(value)
        length = c.sizeof(value)
        original = c.string_at(address, length)
        self.addCleanup(c.memmove, address, original, length)
        c.memset(address, 0, length)
        return value

    def setUp(self) -> None:
        self.fd_table = self.record(c.c_uint8 * 1024, "kernel_user_fd_xor")
        self.pipes = self.record(c.c_uint8 * (PIPE_COUNT * PIPE_SIZE), "kernel_user_pipes")
        self.rings = self.record(c.c_uint8 * (PIPE_COUNT * 65536), "kernel_user_pipe_rings")
        self.eventfds = self.record(c.c_uint8 * (8 * 16), "kernel_user_eventfds")
        self.write_count = self.record(c.c_uint64, "kernel_user_write_count")
        self.plan = self.record(c.c_uint8 * LOAD_PLAN_BYTES, "kernel_elf64_test_plan")
        self.serial = self.record(c.c_uint8 * SERIAL_CAPTURE_BYTES, "kernel_user_host_serial_bytes")
        self.serial_len = self.record(c.c_size_t, "kernel_user_host_serial_len")

    def set_readable_spans(self, spans: list[tuple[int, int]]) -> None:
        if len(spans) > 16:
            raise ValueError("the ELF plan has at most 16 readable segments")
        c.memset(c.addressof(self.plan), 0, c.sizeof(self.plan))
        c.c_uint32.from_buffer(self.plan, 16).value = len(spans)
        c.c_uint32.from_buffer(self.plan, 20).value = 1  # PLAN_FLAG_VALID
        for index, (address, length) in enumerate(spans):
            segment = 80 + index * 48
            c.c_uint64.from_buffer(self.plan, segment + 8).value = address
            c.c_uint64.from_buffer(self.plan, segment + 24).value = length
            c.c_uint32.from_buffer(self.plan, segment + 32).value = 4  # PF_R

    def make_iovecs(
        self,
        payloads: list[bytes | None],
        *,
        unreadable_payloads: set[int] | None = None,
    ):
        vectors = (Iovec * len(payloads))()
        buffers: list[object] = []
        spans = [(c.addressof(vectors), c.sizeof(vectors))]
        unreadable = unreadable_payloads or set()
        for index, payload in enumerate(payloads):
            if payload is None:
                vectors[index] = Iovec(1, 0)
                continue
            buffer = (c.c_uint8 * len(payload)).from_buffer_copy(payload)
            buffers.append(buffer)
            vectors[index] = Iovec(c.addressof(buffer), len(payload))
            if index not in unreadable and payload:
                spans.append((c.addressof(buffer), len(payload)))
        self.set_readable_spans(spans)
        return vectors, buffers

    def set_pipe(
        self,
        fd: int = 30,
        slot: int = 2,
        *,
        readers: int = 1,
        head: int = 0,
        queued: int = 0,
    ) -> int:
        row = slot * PIPE_SIZE
        self.store_fd(fd, FD_PIPE_WRITE | slot)
        self.pipes[row + PIPE_IN_USE_OFFSET] = 1
        self.pipes[row + PIPE_READERS_OFFSET] = readers
        c.c_uint32.from_buffer(self.pipes, row + PIPE_HEAD_OFFSET).value = head
        c.c_uint32.from_buffer(self.pipes, row + PIPE_COUNT_OFFSET).value = queued
        return row

    def test_console_vectors_are_written_in_order_and_count_once(self) -> None:
        vectors, buffers = self.make_iovecs([b"alpha", None, b"beta"])
        self.assertEqual(self.writev(1, c.addressof(vectors), 3), 9)
        self.assertEqual(self.serial_len.value, 9)
        self.assertEqual(bytes(self.serial[:9]), b"alphabeta")
        self.assertEqual(self.write_count.value, 1)
        self.assertEqual(len(buffers), 2)

    def test_zero_count_and_empty_vectors_do_not_read_or_write_buffers(self) -> None:
        self.assertEqual(self.writev(1, 0, 0), 0)
        vectors, _buffers = self.make_iovecs([None, None])
        self.assertEqual(self.writev(1, c.addressof(vectors), 2), 0)
        self.assertEqual(self.serial_len.value, 0)
        self.assertEqual(self.write_count.value, 0)

    def test_pwritev2_position_minus_one_uses_the_rust_writev_dispatch(self) -> None:
        vectors, _buffers = self.make_iovecs([b"position", b"-one"])
        self.assertEqual(
            self.pwritev2_minus_one(1, c.addressof(vectors), 2, 0),
            len(b"position-one"),
        )
        self.assertEqual(bytes(self.serial[:self.serial_len.value]), b"position-one")
        self.assertEqual(self.write_count.value, 1)

    def test_descriptor_and_iovec_count_errors_precede_pointer_access(self) -> None:
        self.assertEqual(self.writev(90, 0, 0), EBADF)
        self.store_fd(91, FD_EVENTFD | 1)
        self.assertEqual(self.writev(91, 0, 0), EINVAL)
        self.assertEqual(self.writev(1, 0, IOV_MAX + 1), EINVAL)
        self.assertEqual(self.writev(1, 0, IOV_MAX), EFAULT)

    def test_bad_iovec_array_and_late_bad_buffer_fail_before_console_output(self) -> None:
        self.set_readable_spans([])
        self.assertEqual(self.writev(1, 0, 1), EFAULT)
        self.assertEqual(self.write_count.value, 0)
        vectors, buffers = self.make_iovecs([b"first", b"unreadable"], unreadable_payloads={1})
        self.assertEqual(self.writev(1, c.addressof(vectors), 2), EFAULT)
        self.assertEqual(self.serial_len.value, 0)
        self.assertEqual(self.write_count.value, 0)
        self.assertEqual(len(buffers), 2)

    def test_pipe_vectored_write_wraps_the_ring_and_preserves_vector_order(self) -> None:
        row, ring = self.set_pipe(head=65534), 2 * 65536
        vectors, _buffers = self.make_iovecs([b"abc", None, b"de"])
        self.assertEqual(self.writev(30, c.addressof(vectors), 3), 5)
        self.assertEqual(bytes(self.rings[ring + 65534:ring + 65536]), b"ab")
        self.assertEqual(bytes(self.rings[ring:ring + 3]), b"cde")
        self.assertEqual(c.c_uint32.from_buffer(self.pipes, row + PIPE_COUNT_OFFSET).value, 5)
        self.assertEqual(self.write_count.value, 0)

    def test_pipe_buf_sized_vector_write_is_atomic_when_space_is_insufficient(self) -> None:
        row, ring = self.set_pipe(queued=65530), 2 * 65536
        vectors, _buffers = self.make_iovecs([b"123456", b"7890"])
        self.assertEqual(self.writev(30, c.addressof(vectors), 2), EAGAIN)
        self.assertEqual(c.c_uint32.from_buffer(self.pipes, row + PIPE_COUNT_OFFSET).value, 65530)
        self.assertTrue(all(value == 0 for value in self.rings[ring:ring + 65536]))

    def test_large_pipe_vector_write_can_finish_short_across_vectors(self) -> None:
        row, ring = self.set_pipe(queued=65530), 2 * 65536
        vectors, _buffers = self.make_iovecs([b"abc", b"def" + b"x" * 4095])
        self.assertEqual(self.writev(30, c.addressof(vectors), 2), 6)
        self.assertEqual(bytes(self.rings[ring + 65530:ring + 65536]), b"abcdef")
        self.assertEqual(c.c_uint32.from_buffer(self.pipes, row + PIPE_COUNT_OFFSET).value, 65536)

    def test_pipe_sigpipe_termination_occurs_after_iovec_preflight(self) -> None:
        row = self.set_pipe(readers=0)
        vectors, _buffers = self.make_iovecs([b"pipe"])
        self.assertEqual(self.writev(30, c.addressof(vectors), 1), 128 + 13)
        self.assertEqual(c.c_uint32.from_buffer(self.pipes, row + PIPE_COUNT_OFFSET).value, 0)

    def test_unreadable_vector_prevents_pipe_signal_or_ring_mutation(self) -> None:
        row = self.set_pipe(readers=0)
        vectors, _buffers = self.make_iovecs([b"valid", b"bad"], unreadable_payloads={1})
        self.assertEqual(self.writev(30, c.addressof(vectors), 2), EFAULT)
        self.assertEqual(c.c_uint32.from_buffer(self.pipes, row + PIPE_COUNT_OFFSET).value, 0)


if __name__ == "__main__":
    unittest.main(verbosity=2)
