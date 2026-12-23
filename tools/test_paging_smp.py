#!/usr/bin/env python3
"""Call the kernel's lock and processor lookup from the host."""
from __future__ import annotations

import ctypes
import unittest

import rust_harness


class RustSmpLookupTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.lib = rust_harness.load()
        cls.find = cls.lib.paging_smp_find_cpu
        cls.find.argtypes = [ctypes.c_uint64, ctypes.c_uint32]
        cls.find.restype = ctypes.c_uint64
        cls.canonical = cls.lib.paging_smp_is_canonical
        cls.canonical.argtypes = [ctypes.c_uint64, ctypes.c_uint32]
        cls.canonical.restype = ctypes.c_uint32

    def test_lookup_checks_the_entire_published_prefix(self):
        storage = ctypes.create_string_buffer(64 * 128 + 127)
        base = (ctypes.addressof(storage) + 127) & ~127
        header = (ctypes.c_uint64 * 15)()
        info = ctypes.addressof(header)
        header[0], header[1], header[2] = (64 << 32) | 0x1f, 64, base
        last = base + 63 * 128
        ctypes.c_uint32.from_address(last).value = 0xfffffffe
        self.assertEqual(self.find(info, 0xfffffffe), last)
        self.assertEqual(self.find(info, 0), base)
        self.assertEqual(self.find(info, 0xfe), 0)
        header[0] = (63 << 32) | 3
        self.assertEqual(self.find(info, 0xfffffffe), 0)

    def test_lookup_rejects_malformed_inventory(self):
        header = (ctypes.c_uint64 * 15)()
        info = ctypes.addressof(header)
        storage = ctypes.create_string_buffer(255)
        base = (ctypes.addressof(storage) + 127) & ~127
        for invalid in (0, info + 1, (1 << 64) - 8):
            self.assertEqual(self.find(invalid, 0), 0)
        for flags, count, capacity, pointer in (
            (1, 1, 1, base), (2, 1, 1, base), (3, 0, 1, base),
            (3, 2, 1, base), (3, 1, 65, base), (3, 65, 65, base),
            (3, 1, 1, 0), (3, 1, 1, base + 8), (3, 1, 1, (1 << 64) - 128),
        ):
            with self.subTest(flags=flags, count=count, capacity=capacity, pointer=pointer):
                header[0], header[1], header[2] = (count << 32) | flags, capacity, pointer
                self.assertEqual(self.find(info, 0), 0)

    def test_shootdown_address_boundaries(self):
        for bits in (48, 57):
            half = 1 << (bits - 1)
            upper = (1 << 64) - half
            for address in (0, half - 1, upper, (1 << 64) - 1):
                self.assertEqual(self.canonical(address, bits), 1)
            for address in (half, upper - 1):
                self.assertEqual(self.canonical(address, bits), 0)
        for bits in (0, 47, 49, 56, 58, 64, 0xffffffff):
            self.assertEqual(self.canonical(0, bits), 0)


class RustOwnerAwareLockTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.library = rust_harness.load()
        cls.acquire = cls.library.paging_global_lock_try_acquire
        cls.acquire.argtypes = []
        cls.acquire.restype = ctypes.c_uint32
        cls.is_owned = cls.library.paging_global_lock_is_owned
        cls.is_owned.argtypes = []
        cls.is_owned.restype = ctypes.c_uint32
        cls.is_held_by = cls.library.paging_global_lock_is_held_by
        cls.is_held_by.argtypes = [ctypes.c_uint64]
        cls.is_held_by.restype = ctypes.c_uint32
        cls.release = cls.library.paging_global_lock_release
        cls.release.argtypes = []
        cls.lock_word = ctypes.c_uint64.in_dll(cls.library, "paging_smp_host_mutation_lock")
        cls.owner = ctypes.c_uint64.in_dll(cls.library, "paging_global_mutation_lock_owner")
        cls.apic_id = ctypes.c_uint32.in_dll(cls.library, "paging_smp_host_apic_id")
        cls.if_enabled = ctypes.c_uint32.in_dll(
            cls.library, "paging_smp_host_interrupts_enabled"
        )

    def setUp(self):
        self.lock_word.value = 0
        self.owner.value = 0
        self.apic_id.value = 0
        self.if_enabled.value = 0

    def test_acquire_publishes_full_apic_owner_and_only_owner_releases(self):
        self.apic_id.value = 0x12345678
        self.assertEqual(self.acquire(), 1)
        self.assertEqual((self.lock_word.value, self.owner.value), (1, 0x12345679))
        self.assertEqual(self.is_owned(), 1)
        self.assertEqual(self.is_held_by(0x12345678), 1)

        self.apic_id.value = 0x12345679
        self.assertEqual(self.is_owned(), 0)
        self.assertEqual(self.is_held_by(0x12345679), 0)
        self.release()
        self.assertEqual((self.lock_word.value, self.owner.value), (1, 0x12345679))

        self.apic_id.value = 0x12345678
        self.release()
        self.assertEqual((self.lock_word.value, self.owner.value), (0, 0))

    def test_interrupt_enabled_calls_fail_closed_without_mutating_lock(self):
        self.apic_id.value = 0x55
        self.if_enabled.value = 1
        self.assertEqual(self.acquire(), 0)
        self.assertEqual(self.is_owned(), 0)
        self.assertEqual(self.is_held_by(0x55), 0)
        self.assertEqual((self.lock_word.value, self.owner.value), (0, 0))

        self.lock_word.value = 1
        self.owner.value = 0x56
        self.release()
        self.assertEqual((self.lock_word.value, self.owner.value), (1, 0x56))

    def test_contenders_and_invalid_current_apic_id_cannot_acquire(self):
        self.apic_id.value = 0x77
        self.lock_word.value = 1
        self.owner.value = 0x78
        self.assertEqual(self.acquire(), 0)
        self.assertEqual((self.lock_word.value, self.owner.value), (1, 0x78))

        self.lock_word.value = 0
        self.owner.value = 0
        self.apic_id.value = 0xFFFFFFFF
        self.assertEqual(self.acquire(), 0)
        self.assertEqual((self.lock_word.value, self.owner.value), (0, 0))

    def test_cross_cpu_query_checks_full_id_bounds_lock_state_and_if(self):
        self.lock_word.value = 1
        self.owner.value = 0xFFFFFFFF
        self.assertEqual(self.is_held_by(0xFFFFFFFE), 1)
        self.assertEqual(self.is_held_by(0xFFFFFFFF), 0)
        self.assertEqual(self.is_held_by(0xFFFFFFFE + 1), 0)

        self.if_enabled.value = 1
        self.assertEqual(self.is_held_by(0xFFFFFFFE), 0)
        self.if_enabled.value = 0
        self.lock_word.value = 0
        self.assertEqual(self.is_held_by(0xFFFFFFFE), 0)


if __name__ == "__main__":
    unittest.main(verbosity=2)
