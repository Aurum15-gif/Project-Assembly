#!/usr/bin/env python3
"""Reference and source-contract tests for AP stack guard reservations.

These tests do not alter real page tables. They specify virtual-range policy
and exercise the Rust ABI implementations through the native host harness.
"""
from __future__ import annotations

from dataclasses import dataclass
from pathlib import Path
import ctypes
import sys
import unittest

sys.path.insert(0, str(Path(__file__).resolve().parent))
import rust_harness  # noqa: E402

ROOT = Path(__file__).resolve().parents[1]
PAGE = 4096
MAX_RANGES = 256
MAX_STACK_PAGES = 16
U64_MAX = (1 << 64) - 1
OWNER_AP_STACK = 1

GUARD_CANONICAL_RUST = (ROOT / "kernel/rust/src/mm/guard_canonical.rs").read_text(encoding="utf-8")
GUARD_LEDGER_RUST = (ROOT / "kernel/rust/src/mm/guard_ledger.rs").read_text(encoding="utf-8")
GUARD_REGISTRY_RUST = (ROOT / "kernel/rust/src/mm/guard_registry.rs").read_text(encoding="utf-8")
APERTURE_REGISTRY_RUST = (ROOT / "kernel/rust/src/mm/aperture_registry.rs").read_text(encoding="utf-8")
AP_RESOURCES = (ROOT / "kernel/cpu/ap_trampoline_resources.asm").read_text(encoding="utf-8")
PAGING_ABI = (ROOT / "include/paging_guard.inc").read_text(encoding="utf-8")
PAGING_INC = (ROOT / "include/paging.inc").read_text(encoding="utf-8")
AP_ABI = (ROOT / "include/ap_trampoline.inc").read_text(encoding="utf-8")
MAKEFILE = (ROOT / "Makefile").read_text(encoding="utf-8")


class GuardError(ValueError):
    pass


def _canonical(value: int, bits: int) -> bool:
    if bits not in (48, 57) or not (0 <= value <= U64_MAX):
        return False
    shift = 64 - bits
    masked = (value << shift) & U64_MAX
    signed = masked
    if signed & (1 << 63):
        signed -= 1 << 64
    signed >>= shift
    return signed == value if value < (1 << 63) else signed == value - (1 << 64)


def _canonical_range(base: int, size: int, bits: int) -> bool:
    if base < 0 or size <= 0 or base > U64_MAX:
        return False
    end = base + size
    if end > U64_MAX + 1:
        return False
    last = end - 1
    return _canonical(base, bits) and _canonical(last, bits) and ((base >> (bits - 1)) & 1) == ((last >> (bits - 1)) & 1)


@dataclass(frozen=True)
class Request:
    root: int
    guard_va: int
    stack_va: int
    stack_pages: int
    launch_generation: int
    apic_id: int
    virtual_bits: int = 48
    owner_id: int = OWNER_AP_STACK

    @property
    def interval(self) -> tuple[int, int]:
        return self.guard_va, self.stack_va + self.stack_pages * PAGE

    def validate(self) -> None:
        if self.root <= 0 or self.root & (PAGE - 1):
            raise GuardError("root alignment")
        if self.owner_id != OWNER_AP_STACK or self.launch_generation <= 0:
            raise GuardError("owner/generation")
        if not (1 <= self.stack_pages <= MAX_STACK_PAGES):
            raise GuardError("stack page count")
        if self.guard_va & (PAGE - 1) or self.stack_va & (PAGE - 1):
            raise GuardError("virtual alignment")
        if self.guard_va + PAGE > U64_MAX or self.guard_va + PAGE != self.stack_va:
            raise GuardError("guard is not immediately below stack")
        if not _canonical_range(self.guard_va, (self.stack_pages + 1) * PAGE, self.virtual_bits):
            raise GuardError("noncanonical or wrapping range")


@dataclass
class GuardRegistry:
    rows: list[Request]
    generation: int = 0
    busy: bool = False

    def __init__(self) -> None:
        self.rows = []
        self.generation = 0
        self.busy = False

    def _validate_registry(self) -> None:
        if self.busy or len(self.rows) > MAX_RANGES:
            raise GuardError("registry unavailable or corrupt")
        if self.rows and self.generation == 0:
            raise GuardError("generation missing")
        for i, left in enumerate(self.rows):
            left.validate()
            for right in self.rows[i + 1 :]:
                if left.root != right.root:
                    continue
                a0, a1 = left.interval
                b0, b1 = right.interval
                if a0 < b1 and b0 < a1:
                    raise GuardError("same-root reservation overlap")

    def check_range(self, root: int, va: int, length: int) -> bool:
        """Return True for a guarded overlap; fail closed on registry corruption."""
        self._validate_registry()
        if root <= 0 or root & (PAGE - 1) or va & (PAGE - 1) or length <= 0:
            raise GuardError("invalid check range")
        end = va + length
        if end > U64_MAX + 1:
            raise GuardError("check range wraps")
        return any(row.root == root and va < row.guard_va + PAGE and row.guard_va < end for row in self.rows)

    def reserve(
        self,
        request: Request,
        *,
        present_pages: set[int] | None = None,
        inactive: bool = True,
        interrupts_enabled: bool = False,
        lock_available: bool = True,
        ledger_valid: bool = True,
    ) -> None:
        request.validate()
        if interrupts_enabled or not lock_available:
            raise GuardError("lock/interrupt state")
        if not inactive or not ledger_valid:
            raise GuardError("address-space state/ledger")
        self._validate_registry()
        present_pages = present_pages or set()
        if request.guard_va in present_pages:
            raise GuardError("guard translation exists")
        exact = next((row for row in self.rows if row.root == request.root and row.guard_va == request.guard_va), None)
        if exact is not None:
            if exact != request:
                raise GuardError("reservation identity conflict")
            return
        for row in self.rows:
            if row.root != request.root:
                continue
            a0, a1 = request.interval
            b0, b1 = row.interval
            if a0 < b1 and b0 < a1:
                raise GuardError("same-root reservation overlap")
        stack_pages = {request.stack_va + i * PAGE for i in range(request.stack_pages)}
        if stack_pages & present_pages:
            raise GuardError("pre-existing stack mapping")
        if len(self.rows) >= MAX_RANGES or self.generation == U64_MAX:
            raise GuardError("registry capacity/generation")
        self.busy = True
        try:
            self.rows.append(request)
            self.generation += 1
        finally:
            self.busy = False

    def release(
        self,
        request: Request,
        *,
        present_pages: set[int] | None = None,
        inactive: bool = True,
        interrupts_enabled: bool = False,
        lock_available: bool = True,
        ledger_valid: bool = True,
        ledger_ranges: list[tuple[int, int]] | None = None,
    ) -> None:
        request.validate()
        if interrupts_enabled or not lock_available or not inactive or not ledger_valid:
            raise GuardError("release precondition")
        self._validate_registry()
        present_pages = present_pages or set()
        try:
            index = self.rows.index(request)
        except ValueError:
            raise GuardError("reservation not found or identity mismatch") from None
        if request.guard_va in present_pages:
            raise GuardError("guard page mapped")
        if any(request.stack_va + i * PAGE in present_pages for i in range(request.stack_pages)):
            raise GuardError("stack still mapped")
        ledger_ranges = ledger_ranges or []
        guard_start, stack_end = request.interval
        if any(start < stack_end and guard_start < end for start, end in ledger_ranges):
            raise GuardError("guard or stack remains in lifecycle ledger")
        if self.generation == U64_MAX:
            raise GuardError("registry generation exhausted")
        self.busy = True
        try:
            self.rows.pop(index)
            self.generation += 1
        finally:
            self.busy = False

    def forget_root(self, root: int, *, lock_held: bool, root_empty: bool) -> None:
        self._validate_registry()
        if not lock_held or not root_empty or root <= 0 or root & (PAGE - 1):
            raise GuardError("root retirement precondition")
        removed = sum(row.root == root for row in self.rows)
        if removed and self.generation > U64_MAX - removed:
            raise GuardError("registry generation exhausted")
        self.busy = True
        try:
            self.rows = [row for row in self.rows if row.root != root]
            self.generation += removed
        finally:
            self.busy = False


class GuardReferenceTests(unittest.TestCase):
    def setUp(self) -> None:
        self.registry = GuardRegistry()
        self.request = Request(
            root=0x1000,
            guard_va=0x400000,
            stack_va=0x401000,
            stack_pages=4,
            launch_generation=9,
            apic_id=2,
        )

    def test_reservation_blocks_guard_page_and_large_mapping_overlap(self) -> None:
        self.registry.reserve(self.request)
        self.assertTrue(self.registry.check_range(self.request.root, self.request.guard_va, PAGE))
        self.assertTrue(self.registry.check_range(self.request.root, self.request.guard_va - PAGE, 2 * PAGE))
        self.assertTrue(self.registry.check_range(self.request.root, self.request.guard_va - 0x100000, 0x200000))
        self.assertFalse(self.registry.check_range(self.request.root, self.request.guard_va + PAGE, PAGE))
        self.assertFalse(self.registry.check_range(0x2000, self.request.guard_va, PAGE))

    def test_exact_rereservation_is_idempotent_during_stack_lifetime(self) -> None:
        self.registry.reserve(self.request)
        live_stack = {self.request.stack_va, self.request.stack_va + PAGE}
        self.registry.reserve(self.request, present_pages=live_stack)
        self.assertEqual(len(self.registry.rows), 1)
        self.assertEqual(self.registry.generation, 1)

    def test_existing_guard_page_is_never_adopted(self) -> None:
        with self.assertRaises(GuardError):
            self.registry.reserve(self.request, present_pages={self.request.guard_va})

    def test_new_reservation_rejects_preexisting_stack_mapping(self) -> None:
        with self.assertRaises(GuardError):
            self.registry.reserve(self.request, present_pages={self.request.stack_va + PAGE})

    def test_same_root_guard_or_stack_overlap_is_rejected(self) -> None:
        self.registry.reserve(self.request)
        conflict = Request(0x1000, 0x402000, 0x403000, 1, 10, 3)
        with self.assertRaises(GuardError):
            self.registry.reserve(conflict)

    def test_different_roots_can_reserve_same_virtual_address(self) -> None:
        self.registry.reserve(self.request)
        other = Request(0x2000, self.request.guard_va, self.request.stack_va, 4, 10, 3)
        self.registry.reserve(other)
        self.assertEqual(len(self.registry.rows), 2)

    def test_release_refuses_while_any_stack_page_is_mapped(self) -> None:
        self.registry.reserve(self.request)
        with self.assertRaises(GuardError):
            self.registry.release(self.request, present_pages={self.request.stack_va + 3 * PAGE})
        self.assertEqual(len(self.registry.rows), 1)
        self.assertTrue(self.registry.check_range(self.request.root, self.request.guard_va, PAGE))

    def test_release_refuses_while_guard_or_stack_ledger_row_remains(self) -> None:
        self.registry.reserve(self.request)
        stack_end = self.request.stack_va + self.request.stack_pages * PAGE
        with self.assertRaises(GuardError):
            self.registry.release(
                self.request,
                ledger_ranges=[(self.request.stack_va + PAGE, self.request.stack_va + 2 * PAGE)],
            )
        with self.assertRaises(GuardError):
            self.registry.release(self.request, ledger_ranges=[(self.request.guard_va, stack_end)])
        self.assertEqual(len(self.registry.rows), 1)

    def test_release_succeeds_only_after_stack_and_guard_are_absent(self) -> None:
        self.registry.reserve(self.request)
        self.registry.release(self.request)
        self.assertFalse(self.registry.check_range(self.request.root, self.request.guard_va, PAGE))
        self.assertEqual(self.registry.rows, [])

    def test_release_requires_exact_launch_identity(self) -> None:
        self.registry.reserve(self.request)
        wrong_generation = Request(0x1000, 0x400000, 0x401000, 4, 10, 2)
        with self.assertRaises(GuardError):
            self.registry.release(wrong_generation)

    def test_guard_range_supports_five_level_canonical_addresses(self) -> None:
        high_guard = 0xFF00000000000000
        request = Request(0x3000, high_guard, high_guard + PAGE, 2, 17, 5, virtual_bits=57)
        self.registry.reserve(request)
        self.assertTrue(self.registry.check_range(0x3000, high_guard, PAGE))

    def test_noncanonical_and_wrapping_guard_ranges_are_rejected(self) -> None:
        noncanonical = Request(0x3000, 0x0100000000000000, 0x0100000000001000, 1, 1, 1, virtual_bits=48)
        with self.assertRaises(GuardError):
            self.registry.reserve(noncanonical)
        wrapping = Request(0x3000, U64_MAX - PAGE + 1, U64_MAX - PAGE + 1 + PAGE, 1, 1, 1, virtual_bits=57)
        with self.assertRaises(GuardError):
            self.registry.reserve(wrapping)

    def test_reserve_requires_inactive_root_disabled_interrupts_and_valid_ledger(self) -> None:
        for kwargs in (
            {"inactive": False},
            {"interrupts_enabled": True},
            {"lock_available": False},
            {"ledger_valid": False},
        ):
            with self.subTest(kwargs=kwargs), self.assertRaises(GuardError):
                self.registry.reserve(self.request, **kwargs)

    def test_registry_busy_fails_closed(self) -> None:
        self.registry.reserve(self.request)
        self.registry.busy = True
        with self.assertRaises(GuardError):
            self.registry.check_range(self.request.root, self.request.guard_va, PAGE)

    def test_registry_capacity_is_bounded(self) -> None:
        self.registry.rows = [
            Request(0x1000, 0x100000 + i * 0x20000, 0x101000 + i * 0x20000, 1, i + 1, i)
            for i in range(MAX_RANGES)
        ]
        self.registry.generation = 1
        extra = Request(0x1000, 0x9000000, 0x9001000, 1, 999, 999)
        with self.assertRaises(GuardError):
            self.registry.reserve(extra)

    def test_root_retirement_removes_only_that_roots_guard_rows(self) -> None:
        self.registry.reserve(self.request)
        other = Request(0x2000, self.request.guard_va, self.request.stack_va, 4, 10, 3)
        self.registry.reserve(other)
        self.registry.forget_root(self.request.root, lock_held=True, root_empty=True)
        self.assertEqual(self.registry.rows, [other])

    def test_root_retirement_requires_lock_and_empty_root(self) -> None:
        self.registry.reserve(self.request)
        with self.assertRaises(GuardError):
            self.registry.forget_root(self.request.root, lock_held=False, root_empty=True)
        with self.assertRaises(GuardError):
            self.registry.forget_root(self.request.root, lock_held=True, root_empty=False)


class RustCanonicalRangeTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.library = rust_harness.load()
        cls.function = None
        if cls.library is None:
            return
        cls.function = cls.library.paging_guard_canonical_range
        cls.function.argtypes = [ctypes.c_uint64, ctypes.c_uint64, ctypes.c_uint32]
        cls.function.restype = ctypes.c_uint32

    def check_range(self, base: int, length: int, bits: int, expected: int) -> None:
        if self.function is None:
            self.skipTest("native x86-64 Linux Rust host harness is required")
        self.assertEqual(self.function(base, length, bits), expected)

    def test_rust_abi_accepts_canonical_ranges(self) -> None:
        for base, length, bits in (
            (0x400000, PAGE, 48),
            (0x00007FFFFFFFF000, PAGE, 48),
            (0xFFFF800000000000, PAGE, 48),
            (0x00FFFFFFFFFFF000, PAGE, 57),
            (0xFF00000000000000, PAGE, 57),
            (U64_MAX, 1, 48),
        ):
            with self.subTest(base=base, length=length, bits=bits):
                self.check_range(base, length, bits, 1)

    def test_rust_abi_rejects_noncanonical_and_cross_half_ranges(self) -> None:
        cases = (
            (0x0000800000000000, PAGE, 48),
            (0x00007FFFFFFFF000, 2 * PAGE, 48),
            (0x00FFFFFFFFFFF000, 2 * PAGE, 57),
            (0x0100000000000000, PAGE, 57),
            (0x00007FFFFFFFF000,
             0xFFFF800000000000 - 0x00007FFFFFFFF000 + 1, 48),
        )
        for base, length, bits in cases:
            with self.subTest(base=base, length=length, bits=bits):
                self.check_range(base, length, bits, 0)

    def test_rust_abi_rejects_empty_invalid_width_and_overflow(self) -> None:
        for base, length, bits in (
            (0x1000, 0, 48),
            (0x1000, PAGE, 39),
            (U64_MAX - PAGE + 1, 2 * PAGE, 57),
        ):
            with self.subTest(base=base, length=length, bits=bits):
                self.check_range(base, length, bits, 0)


class RustLedgerRangeTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.library = rust_harness.load()
        cls.function = None
        if cls.library is None:
            return
        cls.function = cls.library.paging_guard_ledger_range_absent
        cls.function.argtypes = [ctypes.c_uint64, ctypes.c_uint64, ctypes.c_uint64]
        cls.function.restype = ctypes.c_uint32

    def call(self, rows, base, length):
        if self.function is None:
            self.skipTest("native x86-64 Linux Rust host harness is required")
        class Mapping(ctypes.Structure):
            _fields_ = [
                ("virtual_base", ctypes.c_uint64),
                ("physical_base", ctypes.c_uint64),
                ("page_count", ctypes.c_uint64),
                ("owner_id", ctypes.c_uint32),
                ("map_flags", ctypes.c_uint32),
                ("flags", ctypes.c_uint32),
                ("reserved", ctypes.c_uint32),
            ]
        class SpaceInfo(ctypes.Structure):
            _fields_ = [
                ("flags", ctypes.c_uint32),
                ("last_error", ctypes.c_uint32),
                ("root_physical", ctypes.c_uint64),
                ("generation", ctypes.c_uint64),
                ("mapping_count", ctypes.c_uint32),
                ("mapping_capacity", ctypes.c_uint32),
                ("mappings_pointer", ctypes.c_uint64),
                ("pcid", ctypes.c_uint32),
                ("level_count", ctypes.c_uint32),
                ("activation_generation", ctypes.c_uint64),
                ("table_page_release_failures", ctypes.c_uint32),
                ("physical_address_bits", ctypes.c_uint32),
            ]
        table = (Mapping * max(1, len(rows)))()
        for index, (virtual_base, page_count) in enumerate(rows):
            table[index] = Mapping(virtual_base, 0x8000, page_count, 2, 0x1f, 1, 0)
        info = SpaceInfo(
            1, 0, 0x1000, 1, len(rows), max(1, len(rows)),
            ctypes.addressof(table) if rows else 0, 0, 4, 0, 0, 48,
        )
        return self.function(ctypes.addressof(info), base, length)

    def test_detects_overlap_but_accepts_adjacent_ranges(self) -> None:
        rows = [(0x4000, 2)]
        self.assertEqual(self.call(rows, 0x5000, PAGE), 0)
        self.assertEqual(self.call(rows, 0x3000, PAGE), 1)
        self.assertEqual(self.call(rows, 0x6000, PAGE), 1)

    def test_empty_ledger_and_invalid_query_handling(self) -> None:
        self.assertEqual(self.call([], 0x4000, PAGE), 1)
        self.assertEqual(self.call([], 0x4000, 0), 0)
        self.assertEqual(self.call([], U64_MAX - 0x7ff, PAGE), 0)

    def test_corrupt_mapping_rows_fail_closed(self) -> None:
        self.assertEqual(self.call([(0x4000, 0)], 0x8000, PAGE), 0)
        self.assertEqual(self.call([(U64_MAX - PAGE + 1, 1)], 0x8000, PAGE), 0)
        self.assertEqual(self.call([(0x4000, U64_MAX // PAGE + 1)], 0x8000, PAGE), 0)


class RustRegistryValidationTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.library = rust_harness.load()
        cls.validate = None
        if cls.library is None:
            return
        cls.validate = cls.library.paging_guard_registry_validate_internal
        cls.validate.argtypes = []
        cls.validate.restype = ctypes.c_uint32
        cls.forget_root = cls.library.paging_guard_forget_root
        cls.forget_root.argtypes = [ctypes.c_uint64]
        cls.forget_root.restype = ctypes.c_uint32
        cls.lock_owned = ctypes.c_uint32.in_dll(cls.library, "paging_guard_host_lock_owned")
        cls.public_validate = cls.library.paging_guard_validate_registry
        cls.public_validate.argtypes = []
        cls.public_validate.restype = ctypes.c_uint32

        class Range(ctypes.Structure):
            _fields_ = [
                ("root_physical", ctypes.c_uint64),
                ("guard_virtual_base", ctypes.c_uint64),
                ("stack_virtual_base", ctypes.c_uint64),
                ("stack_page_count", ctypes.c_uint64),
                ("launch_generation", ctypes.c_uint64),
                ("apic_id", ctypes.c_uint32),
                ("owner_id", ctypes.c_uint32),
                ("virtual_address_bits", ctypes.c_uint32),
                ("flags", ctypes.c_uint32),
                ("reserved", ctypes.c_uint32),
                ("reserved2", ctypes.c_uint32),
            ]
        cls.Range = Range
        cls.state = ctypes.c_uint32.in_dll(cls.library, "paging_guard_registry_state")
        cls.count = ctypes.c_uint32.in_dll(cls.library, "paging_guard_registry_count")
        cls.generation = ctypes.c_uint64.in_dll(cls.library, "paging_guard_registry_generation")
        cls.rows = (Range * MAX_RANGES).in_dll(cls.library, "paging_guard_registry_rows")

    def setUp(self):
        if self.validate is None:
            self.skipTest("native x86-64 Linux Rust host harness is required")
        self.state.value = 0
        self.count.value = 0
        self.generation.value = 0
        self.lock_owned.value = 0
        for index in range(MAX_RANGES):
            self.rows[index] = self.Range()

    def valid_row(self, **changes):
        values = dict(
            root_physical=0x1000,
            guard_virtual_base=0x400000,
            stack_virtual_base=0x401000,
            stack_page_count=2,
            launch_generation=9,
            apic_id=2,
            owner_id=OWNER_AP_STACK,
            virtual_address_bits=48,
            flags=1,
            reserved=0,
            reserved2=0,
        )
        values.update(changes)
        return self.Range(**values)

    def publish(self, rows):
        self.state.value = 1
        self.count.value = len(rows)
        self.generation.value = 1
        for index, row in enumerate(rows):
            self.rows[index] = row

    def test_public_validation_entry_matches_internal_validator(self):
        self.assertEqual(self.public_validate(), self.validate())
        self.state.value = 2
        self.assertEqual(self.public_validate(), self.validate())

    def test_empty_registry_requires_zero_count_and_generation(self):
        self.assertEqual(self.validate(), 1)
        self.count.value = 1
        self.assertEqual(self.validate(), 0)
        self.count.value = 0
        self.generation.value = 1
        self.assertEqual(self.validate(), 0)

    def test_valid_rows_and_root_scoped_disjointness(self):
        first = self.valid_row()
        self.publish([first])
        self.assertEqual(self.validate(), 1)

        adjacent = self.valid_row(
            guard_virtual_base=0x403000,
            stack_virtual_base=0x404000,
            stack_page_count=1,
        )
        self.publish([first, adjacent])
        self.assertEqual(self.validate(), 1)

        overlap = self.valid_row(
            guard_virtual_base=0x402000,
            stack_virtual_base=0x403000,
            stack_page_count=1,
        )
        self.publish([first, overlap])
        self.assertEqual(self.validate(), 0)

        other_root = self.valid_row(root_physical=0x2000)
        self.publish([first, other_root])
        self.assertEqual(self.validate(), 1)

    def test_valid_five_level_upper_half_range(self):
        high = 0xFF00000000000000
        self.publish([self.valid_row(
            guard_virtual_base=high,
            stack_virtual_base=high + PAGE,
            stack_page_count=2,
            virtual_address_bits=57,
        )])
        self.assertEqual(self.validate(), 1)

    def test_invalid_registry_state_and_capacity_fail_closed(self):
        self.state.value = 2
        self.assertEqual(self.validate(), 0)
        self.state.value = 3
        self.assertEqual(self.validate(), 0)
        self.state.value = 1
        self.count.value = MAX_RANGES + 1
        self.generation.value = 1
        self.assertEqual(self.validate(), 0)
        self.count.value = 0
        self.generation.value = 0
        self.assertEqual(self.validate(), 0)

    def test_forget_root_requires_owned_lock_and_aligned_root(self):
        self.publish([self.valid_row()])
        self.assertEqual(self.forget_root(0x1000), 0)
        self.assertEqual(self.forget_root(0x1001), 0)
        self.assertEqual(self.count.value, 1)
        self.lock_owned.value = 1
        self.assertEqual(self.forget_root(0x1000), 1)
        self.assertEqual(self.count.value, 0)
        self.assertEqual(self.generation.value, 2)
        self.assertEqual(self.state.value, 1)

    def test_forget_root_compacts_rows_and_preserves_other_roots(self):
        first = self.valid_row()
        second = self.valid_row(
            guard_virtual_base=0x403000,
            stack_virtual_base=0x404000,
            stack_page_count=1,
            launch_generation=10,
        )
        other = self.valid_row(root_physical=0x2000)
        self.publish([first, second, other])
        self.lock_owned.value = 1
        self.assertEqual(self.forget_root(0x1000), 1)
        self.assertEqual(self.count.value, 1)
        self.assertEqual(self.rows[0].root_physical, 0x2000)
        self.assertEqual(self.generation.value, 3)
        self.assertEqual(self.validate(), 1)

    def test_forget_root_generation_overflow_is_atomic(self):
        self.publish([self.valid_row()])
        self.generation.value = U64_MAX
        self.lock_owned.value = 1
        self.assertEqual(self.forget_root(0x1000), 0)
        self.assertEqual(self.state.value, 1)
        self.assertEqual(self.count.value, 1)
        self.assertEqual(self.generation.value, U64_MAX)
        self.assertEqual(self.rows[0].root_physical, 0x1000)

    def test_forget_root_without_matching_rows_is_idempotent(self):
        self.publish([self.valid_row(root_physical=0x2000)])
        self.lock_owned.value = 1
        self.assertEqual(self.forget_root(0x1000), 1)
        self.assertEqual(self.count.value, 1)
        self.assertEqual(self.generation.value, 1)

    def test_malformed_rows_fail_closed(self):
        invalid = (
            {"root_physical": 0},
            {"root_physical": 0x1001},
            {"guard_virtual_base": 0x400001},
            {"stack_virtual_base": 0x402000},
            {"stack_page_count": 0},
            {"stack_page_count": 17},
            {"launch_generation": 0},
            {"owner_id": OWNER_AP_STACK + 1},
            {"virtual_address_bits": 49},
            {"flags": 0},
            {"reserved": 1},
            {"reserved2": 1},
            {"guard_virtual_base": 0x0000800000000000,
             "stack_virtual_base": 0x0000800000001000},
            {"guard_virtual_base": 0x00007FFFFFFFF000,
             "stack_virtual_base": 0x0000800000000000,
             "stack_page_count": 1},
            {"guard_virtual_base": U64_MAX - PAGE + 1},
        )
        for changes in invalid:
            with self.subTest(changes=changes):
                self.publish([self.valid_row(**changes)])
                self.assertEqual(self.validate(), 0)


class RustGuardRangeCheckTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.library = rust_harness.load()
        cls.check = None
        if cls.library is None:
            return
        cls.check = cls.library.paging_guard_check_range
        cls.check.argtypes = [ctypes.c_uint64, ctypes.c_uint64, ctypes.c_uint64]
        cls.check.restype = ctypes.c_uint32

        class Range(ctypes.Structure):
            _fields_ = [
                ("root_physical", ctypes.c_uint64),
                ("guard_virtual_base", ctypes.c_uint64),
                ("stack_virtual_base", ctypes.c_uint64),
                ("stack_page_count", ctypes.c_uint64),
                ("launch_generation", ctypes.c_uint64),
                ("apic_id", ctypes.c_uint32),
                ("owner_id", ctypes.c_uint32),
                ("virtual_address_bits", ctypes.c_uint32),
                ("flags", ctypes.c_uint32),
                ("reserved", ctypes.c_uint32),
                ("reserved2", ctypes.c_uint32),
            ]
        cls.Range = Range
        cls.state = ctypes.c_uint32.in_dll(cls.library, "paging_guard_registry_state")
        cls.count = ctypes.c_uint32.in_dll(cls.library, "paging_guard_registry_count")
        cls.generation = ctypes.c_uint64.in_dll(cls.library, "paging_guard_registry_generation")
        cls.rows = (Range * MAX_RANGES).in_dll(cls.library, "paging_guard_registry_rows")

    def setUp(self):
        if self.check is None:
            self.skipTest("native x86-64 Linux Rust host harness is required")
        self.state.value = 0
        self.count.value = 0
        self.generation.value = 0
        for index in range(MAX_RANGES):
            self.rows[index] = self.Range()

    def valid_row(self, **changes):
        values = dict(
            root_physical=0x1000,
            guard_virtual_base=0x400000,
            stack_virtual_base=0x401000,
            stack_page_count=2,
            launch_generation=9,
            apic_id=2,
            owner_id=OWNER_AP_STACK,
            virtual_address_bits=48,
            flags=1,
            reserved=0,
            reserved2=0,
        )
        values.update(changes)
        return self.Range(**values)

    def publish(self, rows):
        self.state.value = 1
        self.count.value = len(rows)
        self.generation.value = 1
        for index, row in enumerate(rows):
            self.rows[index] = row

    def call_check(self, root, base, length):
        return self.check(root, base, length)

    def test_empty_registry_and_nonmatching_root_are_clear(self):
        self.assertEqual(self.call_check(0x1000, 0x400000, PAGE), 0)
        self.publish([self.valid_row(root_physical=0x2000)])
        self.assertEqual(self.call_check(0x1000, 0x400000, PAGE), 0)

    def test_rejects_overlap_with_guard_page_but_not_adjacent_stack_range(self):
        self.publish([self.valid_row()])
        self.assertEqual(self.call_check(0x1000, 0x400000, PAGE), 27)
        self.assertEqual(self.call_check(0x1000, 0x3FF000, 2 * PAGE), 27)
        self.assertEqual(self.call_check(0x1000, 0x401000, PAGE), 0)
        self.assertEqual(self.call_check(0x1000, 0x400000 + PAGE, PAGE), 0)
        self.assertEqual(self.call_check(0x2000, 0x400000, PAGE), 0)

    def test_wide_query_detects_guard_and_other_roots_remain_isolated(self):
        self.publish([
            self.valid_row(),
            self.valid_row(root_physical=0x2000),
        ])
        self.assertEqual(self.call_check(0x1000, 0x3F0000, 0x20000), 27)
        self.assertEqual(self.call_check(0x3000, 0x3F0000, 0x20000), 0)

    def test_invalid_inputs_and_wrapping_ranges_fail_closed(self):
        for root, base, length in (
            (0, 0x400000, PAGE),
            (0x1001, 0x400000, PAGE),
            (0x1000, 0x400001, PAGE),
            (0x1000, 0x400000, 0),
            (0x1000, U64_MAX - PAGE + 1, 2 * PAGE),
        ):
            with self.subTest(root=root, base=base, length=length):
                self.assertEqual(self.call_check(root, base, length), 28)

    def test_registry_corruption_or_busy_state_fails_closed(self):
        self.state.value = 2
        self.assertEqual(self.call_check(0x1000, 0x400000, PAGE), 28)
        self.state.value = 1
        self.count.value = MAX_RANGES + 1
        self.generation.value = 1
        self.assertEqual(self.call_check(0x1000, 0x400000, PAGE), 28)
        self.count.value = 0
        self.generation.value = 0
        self.assertEqual(self.call_check(0x1000, 0x400000, PAGE), 28)

    def test_corrupt_row_fails_closed(self):
        self.publish([self.valid_row(guard_virtual_base=0x0000800000000000,
                                     stack_virtual_base=0x0000800000001000)])
        self.assertEqual(self.call_check(0x1000, 0x400000, PAGE), 28)


class RustGuardReservationTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.library = rust_harness.load()
        cls.reserve = cls.release = None
        if cls.library is None:
            return
        cls.reserve = cls.library.paging_guard_reserve
        cls.release = cls.library.paging_guard_release
        for function in (cls.reserve, cls.release):
            function.argtypes = [ctypes.c_uint64, ctypes.c_uint64, ctypes.c_uint64]
            function.restype = ctypes.c_uint32

        class PagingInfo(ctypes.Structure):
            _fields_ = [
                ("flags", ctypes.c_uint32), ("last_error", ctypes.c_uint32),
                ("cr0", ctypes.c_uint64), ("cr3_raw", ctypes.c_uint64),
                ("root_physical", ctypes.c_uint64), ("cr4", ctypes.c_uint64),
                ("efer", ctypes.c_uint64), ("physical_address_bits", ctypes.c_uint32),
                ("virtual_address_bits", ctypes.c_uint32), ("level_count", ctypes.c_uint32),
                ("reserved", ctypes.c_uint32),
            ]
        class SpaceInfo(ctypes.Structure):
            _fields_ = [
                ("flags", ctypes.c_uint32), ("last_error", ctypes.c_uint32),
                ("root_physical", ctypes.c_uint64), ("generation", ctypes.c_uint64),
                ("mapping_count", ctypes.c_uint32), ("mapping_capacity", ctypes.c_uint32),
                ("mappings_pointer", ctypes.c_uint64), ("pcid", ctypes.c_uint32),
                ("level_count", ctypes.c_uint32), ("activation_generation", ctypes.c_uint64),
                ("table_page_release_failures", ctypes.c_uint32), ("physical_address_bits", ctypes.c_uint32),
            ]
        class SpaceContext(ctypes.Structure):
            _fields_ = [
                ("target_paging_info", ctypes.c_uint64), ("active_paging_info", ctypes.c_uint64),
                ("table_resolver", ctypes.c_uint64), ("resolver_cookie", ctypes.c_uint64),
                ("table_owner_validator", ctypes.c_uint64), ("table_owner_cookie", ctypes.c_uint64),
                ("target_validator", ctypes.c_uint64), ("target_cookie", ctypes.c_uint64),
                ("serialization_lock", ctypes.c_uint64), ("flags", ctypes.c_uint32),
                ("reserved", ctypes.c_uint32),
            ]
        class Reservation(ctypes.Structure):
            _fields_ = [
                ("guard_virtual_base", ctypes.c_uint64), ("stack_virtual_base", ctypes.c_uint64),
                ("stack_page_count", ctypes.c_uint64), ("launch_generation", ctypes.c_uint64),
                ("apic_id", ctypes.c_uint32), ("owner_id", ctypes.c_uint32),
                ("virtual_address_bits", ctypes.c_uint32), ("flags", ctypes.c_uint32),
                ("reserved", ctypes.c_uint32), ("reserved2", ctypes.c_uint32),
            ]
        class Mapping(ctypes.Structure):
            _fields_ = [
                ("virtual_base", ctypes.c_uint64), ("physical_base", ctypes.c_uint64),
                ("page_count", ctypes.c_uint64), ("owner_id", ctypes.c_uint32),
                ("map_flags", ctypes.c_uint32), ("flags", ctypes.c_uint32),
                ("reserved", ctypes.c_uint32),
            ]
        class Range(ctypes.Structure):
            _fields_ = [
                ("root_physical", ctypes.c_uint64), ("guard_virtual_base", ctypes.c_uint64),
                ("stack_virtual_base", ctypes.c_uint64), ("stack_page_count", ctypes.c_uint64),
                ("launch_generation", ctypes.c_uint64), ("apic_id", ctypes.c_uint32),
                ("owner_id", ctypes.c_uint32), ("virtual_address_bits", ctypes.c_uint32),
                ("flags", ctypes.c_uint32), ("reserved", ctypes.c_uint32), ("reserved2", ctypes.c_uint32),
            ]
        class ApertureRow(ctypes.Structure):
            _fields_ = [
                ("root_physical", ctypes.c_uint64),
                ("root_set_pointer", ctypes.c_uint64),
                ("root_generation", ctypes.c_uint64),
                ("root_set_generation", ctypes.c_uint64),
                ("manifest_generation", ctypes.c_uint64),
                ("manifest_fingerprint", ctypes.c_uint64),
                ("manifest_hash", ctypes.c_uint64),
                ("virtual_base", ctypes.c_uint64),
                ("virtual_end", ctypes.c_uint64),
                ("capability", ctypes.c_uint64),
                ("manifest_count", ctypes.c_uint32),
                ("virtual_address_bits", ctypes.c_uint32),
                ("flags", ctypes.c_uint32),
                ("reserved", ctypes.c_uint32),
            ]
        cls.ApertureRow = ApertureRow
        cls.PagingInfo = PagingInfo
        cls.SpaceInfo = SpaceInfo
        cls.SpaceContext = SpaceContext
        cls.Reservation = Reservation
        cls.Mapping = Mapping
        cls.Range = Range
        lib = cls.library
        cls.registry_state = ctypes.c_uint32.in_dll(lib, "paging_guard_registry_state")
        cls.registry_count = ctypes.c_uint32.in_dll(lib, "paging_guard_registry_count")
        cls.registry_generation = ctypes.c_uint64.in_dll(lib, "paging_guard_registry_generation")
        cls.registry_rows = (Range * MAX_RANGES).in_dll(lib, "paging_guard_registry_rows")
        cls.lock_owned = ctypes.c_uint32.in_dll(lib, "paging_guard_host_lock_owned")
        cls.lock_available = ctypes.c_uint32.in_dll(lib, "paging_guard_host_lock_available")
        cls.pair_status = ctypes.c_uint32.in_dll(lib, "paging_guard_host_pair_status")
        cls.ledger_status = ctypes.c_uint32.in_dll(lib, "paging_guard_host_ledger_status")
        cls.ap_state = ctypes.c_uint32.in_dll(lib, "paging_aperture_registry_state")
        cls.ap_count = ctypes.c_uint32.in_dll(lib, "paging_aperture_registry_count")
        cls.ap_token = ctypes.c_uint64.in_dll(lib, "paging_aperture_token_counter")
        cls.ap_rows = (ApertureRow * 16).in_dll(lib, "paging_aperture_registry_rows")
        cls.ap_manifest_hash = (ctypes.c_uint64 * 65_536).in_dll(
            lib, "paging_alias_manifest_hash"
        )
        cls.walk_present = ctypes.c_uint64.in_dll(lib, "paging_guard_host_walk_present_va")

    def setUp(self):
        if self.reserve is None:
            self.skipTest("native x86-64 Linux Rust host harness is required")
        self.registry_state.value = 0
        self.registry_count.value = 0
        self.registry_generation.value = 0
        for index in range(MAX_RANGES):
            self.registry_rows[index] = self.Range()
        self.lock_owned.value = 0
        self.lock_available.value = 1
        self.pair_status.value = 0
        self.ledger_status.value = 0
        self.ap_state.value = 0
        self.ap_count.value = 0
        self.ap_token.value = 0
        ctypes.memset(ctypes.addressof(self.ap_manifest_hash), 0, ctypes.sizeof(self.ap_manifest_hash))
        for index in range(16):
            self.ap_rows[index] = self.ApertureRow()
        self.walk_present.value = 0
        self.mapping = None
        self.make_world()

    def make_world(self, root=0x3000, guard=0x400000, pages=2, width=48):
        self.target = self.PagingInfo()
        self.target.flags = 1
        self.target.root_physical = root
        self.target.physical_address_bits = 48
        self.target.virtual_address_bits = width
        self.target.level_count = 4 if width == 48 else 5
        self.active = self.PagingInfo()
        self.active.flags = 1
        self.active.root_physical = 0x1000
        self.active.physical_address_bits = 48
        self.active.virtual_address_bits = width
        self.active.level_count = self.target.level_count
        self.space = self.SpaceInfo()
        self.space.flags = 1 | 8  # VALID | TLB_FLUSH_REQUIRED (allowed before first activation)
        self.space.root_physical = root
        self.space.generation = 1
        self.space.mapping_count = 0
        self.space.mapping_capacity = 1
        self.space.mappings_pointer = 0
        self.space.pcid = 0
        self.space.level_count = self.target.level_count
        self.space.physical_address_bits = 48
        self.context = self.SpaceContext()
        self.context.target_paging_info = ctypes.addressof(self.target)
        self.context.active_paging_info = ctypes.addressof(self.active)
        self.context.table_resolver = 1
        self.context.table_owner_validator = 2
        self.context.target_validator = 3
        self.context.serialization_lock = 0x8000
        self.context.flags = 1
        self.request = self.Reservation(
            guard, guard + PAGE, pages, 9, 2, OWNER_AP_STACK, width, 1, 0, 0,
        )

    def reserve_call(self):
        return self.reserve(
            ctypes.addressof(self.space), ctypes.addressof(self.context),
            ctypes.addressof(self.request),
        )

    def release_call(self):
        return self.release(
            ctypes.addressof(self.space), ctypes.addressof(self.context),
            ctypes.addressof(self.request),
        )

    def publish_rows(self, rows, generation=1):
        self.registry_state.value = 1
        self.registry_count.value = len(rows)
        self.registry_generation.value = generation
        for index, row in enumerate(rows):
            self.registry_rows[index] = row

    def row(self, index, root=0x3000):
        guard = 0x10000000 + index * 0x20000
        return self.Range(root, guard, guard + PAGE, 1, index + 1, index,
                          OWNER_AP_STACK, 48, 1, 0, 0)

    def test_reserve_publishes_one_guard_row_and_advances_generation(self):
        self.assertEqual(self.reserve_call(), 0)
        self.assertEqual((self.registry_state.value, self.registry_count.value,
                          self.registry_generation.value), (1, 1, 1))
        row = self.registry_rows[0]
        self.assertEqual((row.root_physical, row.guard_virtual_base,
                          row.stack_virtual_base, row.stack_page_count,
                          row.launch_generation, row.apic_id), (0x3000, 0x400000,
                          0x401000, 2, 9, 2))
        self.assertEqual(self.lock_owned.value, 0)

    def test_exact_reregistration_is_idempotent_even_with_a_live_stack_leaf(self):
        self.assertEqual(self.reserve_call(), 0)
        self.walk_present.value = self.request.stack_virtual_base
        self.assertEqual(self.reserve_call(), 0)
        self.assertEqual((self.registry_count.value, self.registry_generation.value), (1, 1))

    def test_reserve_rejects_identity_conflicts_and_same_root_overlap(self):
        self.assertEqual(self.reserve_call(), 0)
        self.request.launch_generation += 1
        self.assertEqual(self.reserve_call(), 4)
        self.request.launch_generation = 9
        self.request.guard_virtual_base = 0x402000
        self.request.stack_virtual_base = 0x403000
        self.request.stack_page_count = 1
        self.assertEqual(self.reserve_call(), 4)

    def test_different_roots_may_reserve_the_same_virtual_extent(self):
        self.assertEqual(self.reserve_call(), 0)
        self.make_world(root=0x4000)
        self.assertEqual(self.reserve_call(), 0)
        self.assertEqual(self.registry_count.value, 2)

    def test_new_reservation_rejects_present_guard_or_stack_pages(self):
        self.walk_present.value = self.request.guard_virtual_base
        self.assertEqual(self.reserve_call(), 5)
        self.walk_present.value = self.request.stack_virtual_base + PAGE
        self.assertEqual(self.reserve_call(), 5)

    def test_new_reservation_rejects_lifecycle_ledger_overlap(self):
        self.mapping = (self.Mapping * 1)()
        self.mapping[0] = self.Mapping(
            self.request.stack_virtual_base, 0x8000, 1, 2, 0x1f, 1, 0
        )
        self.space.mapping_count = 1
        self.space.mappings_pointer = ctypes.addressof(self.mapping)
        self.assertEqual(self.reserve_call(), 6)

    def test_reserve_maps_preflight_lock_state_ledger_and_registry_errors(self):
        # Exercise the real aperture conflict reader with a valid same-root
        # reservation covering this AP stack's guard and stack pages.
        self.ap_rows[0] = self.ApertureRow(
            0x3000, 0x8000, 1, 1, 1, 0x1234,
            ctypes.addressof(self.ap_manifest_hash),
            0, 0x10000000, 1, 1, 48, 1, 0,
        )
        self.ap_state.value = 1
        self.ap_count.value = 1
        self.ap_token.value = 1
        self.assertEqual(self.reserve_call(), 4)
        self.ap_state.value = 0
        self.ap_count.value = 0
        self.ap_token.value = 0
        self.pair_status.value = 1
        self.assertEqual(self.reserve_call(), 9)
        self.pair_status.value = 0
        self.lock_available.value = 0
        self.assertEqual(self.reserve_call(), 2)
        self.lock_available.value = 1
        self.ledger_status.value = 1
        self.assertEqual(self.reserve_call(), 6)
        self.ledger_status.value = 0
        self.registry_state.value = 2
        self.assertEqual(self.reserve_call(), 8)
        self.assertEqual(self.lock_owned.value, 0)

    def test_reserve_rejects_invalid_requests_inactive_roots_and_full_registry(self):
        self.request.owner_id = 9
        self.assertEqual(self.reserve_call(), 1)
        self.request.owner_id = OWNER_AP_STACK
        self.space.flags |= 2  # SEALED
        self.assertEqual(self.reserve_call(), 9)
        self.space.flags = 1 | 8
        self.publish_rows([self.row(i) for i in range(MAX_RANGES)])
        self.assertEqual(self.reserve_call(), 3)

    def test_reserve_rejects_generation_exhaustion(self):
        self.publish_rows([], generation=U64_MAX)
        self.assertEqual(self.reserve_call(), 7)

    def test_release_removes_reservation_only_after_all_pages_are_absent(self):
        self.assertEqual(self.reserve_call(), 0)
        self.assertEqual(self.release_call(), 0)
        self.assertEqual((self.registry_state.value, self.registry_count.value,
                          self.registry_generation.value), (1, 0, 2))
        self.assertEqual(self.lock_owned.value, 0)

    def test_release_requires_exact_identity_and_absent_guard_and_stack(self):
        self.assertEqual(self.reserve_call(), 0)
        self.request.launch_generation += 1
        self.assertEqual(self.release_call(), 4)
        self.request.launch_generation -= 1
        self.walk_present.value = self.request.stack_virtual_base + PAGE
        self.assertEqual(self.release_call(), 5)
        self.walk_present.value = self.request.guard_virtual_base
        self.assertEqual(self.release_call(), 5)

    def test_release_refuses_ledger_overlap_and_generation_overflow(self):
        self.assertEqual(self.reserve_call(), 0)
        self.mapping = (self.Mapping * 1)()
        self.mapping[0] = self.Mapping(
            self.request.stack_virtual_base, 0x8000, 1, 2, 0x1f, 1, 0
        )
        self.space.mapping_count = 1
        self.space.mappings_pointer = ctypes.addressof(self.mapping)
        self.assertEqual(self.release_call(), 6)
        self.space.mapping_count = 0
        self.space.mappings_pointer = 0
        self.registry_generation.value = U64_MAX
        self.assertEqual(self.release_call(), 8)
        self.assertEqual(self.registry_count.value, 1)

    def test_release_rejects_missing_row_and_busy_lock(self):
        self.lock_available.value = 0
        self.assertEqual(self.release_call(), 2)
        self.lock_available.value = 1
        self.assertEqual(self.release_call(), 4)




class RustApertureReserveTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.library = rust_harness.load()
        cls.reserve = cls.library.paging_aperture_reserve
        cls.authorize_commit = cls.library.paging_aperture_authorize_commit
        cls.authorize_commit.argtypes = [ctypes.c_uint64, ctypes.c_uint64]
        cls.authorize_commit.restype = ctypes.c_uint32
        cls.reserve.argtypes = [ctypes.c_uint64, ctypes.c_uint64, ctypes.c_uint64, ctypes.c_uint64]

        class Result(ctypes.Structure):
            _fields_ = [("status", ctypes.c_uint64), ("capability", ctypes.c_uint64)]
        cls.Result = Result
        cls.reserve.restype = Result
        cls.release = cls.library.paging_aperture_release
        cls.release.argtypes = [ctypes.c_uint64, ctypes.c_uint64, ctypes.c_uint64, ctypes.c_uint64]
        cls.release.restype = ctypes.c_uint32
        cls.verify = cls.library.paging_aperture_verify
        cls.verify.argtypes = [ctypes.c_uint64, ctypes.c_uint64, ctypes.c_uint64, ctypes.c_uint64]
        cls.verify.restype = ctypes.c_uint32
        cls.table_resolver = cls.library.paging_aperture_table_resolver
        cls.table_resolver.argtypes = [ctypes.c_uint64, ctypes.c_uint64]
        cls.table_resolver.restype = ctypes.c_uint64

        class ResolverContext(ctypes.Structure):
            _fields_ = [
                ("root_set_info", ctypes.c_uint64),
                ("root_physical", ctypes.c_uint64),
                ("root_generation", ctypes.c_uint64),
                ("root_set_generation", ctypes.c_uint64),
                ("manifest_generation", ctypes.c_uint64),
                ("capability", ctypes.c_uint64),
                ("flags", ctypes.c_uint32),
                ("reserved", ctypes.c_uint32),
            ]
        class EditContext(ctypes.Structure):
            _fields_ = [
                ("paging_info", ctypes.c_uint64),
                ("table_resolver", ctypes.c_uint64),
                ("resolver_cookie", ctypes.c_uint64),
                ("target_validator", ctypes.c_uint64),
                ("target_cookie", ctypes.c_uint64),
                ("target_owner_id", ctypes.c_uint32),
                ("flags", ctypes.c_uint32),
                ("reserved", ctypes.c_uint64),
            ]
        class CommitContext(ctypes.Structure):
            _fields_ = [
                ("edit_context", ctypes.c_uint64),
                ("active_paging_info", ctypes.c_uint64),
                ("table_owner_validator", ctypes.c_uint64),
                ("table_owner_cookie", ctypes.c_uint64),
                ("writable_alias_resolver", ctypes.c_uint64),
                ("writable_cookie", ctypes.c_uint64),
                ("serialization_lock", ctypes.c_uint64),
                ("flags", ctypes.c_uint32),
                ("table_owner_id", ctypes.c_uint32),
                ("reserved", ctypes.c_uint64),
                ("mmio_registry", ctypes.c_uint64),
                ("mmio_handle", ctypes.c_uint64),
                ("cache_policy", ctypes.c_uint64),
                ("reserved2", ctypes.c_uint64),
            ]
        class EditPlan(ctypes.Structure):
            _fields_ = [
                ("virtual_address", ctypes.c_uint64),
                ("physical_address", ctypes.c_uint64),
                ("leaf_entry", ctypes.c_uint64),
                ("parent_table_physical", ctypes.c_uint64),
                ("indices", ctypes.c_uint64 * 5),
                ("level_count", ctypes.c_uint32),
                ("missing_level", ctypes.c_uint32),
                ("map_flags", ctypes.c_uint32),
                ("owner_id", ctypes.c_uint32),
                ("plan_flags", ctypes.c_uint32),
                ("reserved", ctypes.c_uint32),
                ("root_physical", ctypes.c_uint64),
                ("cr3_raw", ctypes.c_uint64),
            ]
        class PagingInfo(ctypes.Structure):
            _fields_ = [
                ("flags", ctypes.c_uint32), ("last_error", ctypes.c_uint32),
                ("cr0", ctypes.c_uint64), ("cr3_raw", ctypes.c_uint64),
                ("root_physical", ctypes.c_uint64), ("cr4", ctypes.c_uint64),
                ("efer", ctypes.c_uint64), ("physical_address_bits", ctypes.c_uint32),
                ("virtual_address_bits", ctypes.c_uint32), ("level_count", ctypes.c_uint32),
                ("reserved", ctypes.c_uint32),
            ]
        class RootSetInfo(ctypes.Structure):
            _fields_ = [
                ("flags", ctypes.c_uint32), ("count", ctypes.c_uint32),
                ("capacity", ctypes.c_uint32), ("reserved0", ctypes.c_uint32),
                ("generation", ctypes.c_uint64), ("roots_pointer", ctypes.c_uint64),
                ("reserved1", ctypes.c_uint64),
            ]
        class RootDescriptor(ctypes.Structure):
            _fields_ = [
                ("paging_info", ctypes.c_uint64), ("table_resolver", ctypes.c_uint64),
                ("resolver_cookie", ctypes.c_uint64), ("table_owner_validator", ctypes.c_uint64),
                ("owner_cookie", ctypes.c_uint64), ("flags", ctypes.c_uint32),
                ("reserved", ctypes.c_uint32),
            ]
        class SpaceInfo(ctypes.Structure):
            _fields_ = [
                ("flags", ctypes.c_uint32), ("last_error", ctypes.c_uint32),
                ("root_physical", ctypes.c_uint64), ("generation", ctypes.c_uint64),
                ("mapping_count", ctypes.c_uint32), ("mapping_capacity", ctypes.c_uint32),
                ("mappings_pointer", ctypes.c_uint64), ("pcid", ctypes.c_uint32),
                ("level_count", ctypes.c_uint32), ("activation_generation", ctypes.c_uint64),
                ("table_page_release_failures", ctypes.c_uint32), ("physical_address_bits", ctypes.c_uint32),
            ]
        class SpaceContext(ctypes.Structure):
            _fields_ = [
                ("target_paging_info", ctypes.c_uint64), ("active_paging_info", ctypes.c_uint64),
                ("table_resolver", ctypes.c_uint64), ("resolver_cookie", ctypes.c_uint64),
                ("table_owner_validator", ctypes.c_uint64), ("table_owner_cookie", ctypes.c_uint64),
                ("target_validator", ctypes.c_uint64), ("target_cookie", ctypes.c_uint64),
                ("serialization_lock", ctypes.c_uint64), ("flags", ctypes.c_uint32),
                ("reserved", ctypes.c_uint32),
            ]
        class ApertureRow(ctypes.Structure):
            _fields_ = [
                ("root_physical", ctypes.c_uint64),
                ("root_set_pointer", ctypes.c_uint64),
                ("root_generation", ctypes.c_uint64),
                ("root_set_generation", ctypes.c_uint64),
                ("manifest_generation", ctypes.c_uint64),
                ("manifest_fingerprint", ctypes.c_uint64),
                ("manifest_hash", ctypes.c_uint64),
                ("virtual_base", ctypes.c_uint64),
                ("virtual_end", ctypes.c_uint64),
                ("capability", ctypes.c_uint64),
                ("manifest_count", ctypes.c_uint32),
                ("virtual_address_bits", ctypes.c_uint32),
                ("flags", ctypes.c_uint32),
                ("reserved", ctypes.c_uint32),
            ]
        class GuardRange(ctypes.Structure):
            _fields_ = [
                ("root_physical", ctypes.c_uint64),
                ("guard_virtual_base", ctypes.c_uint64),
                ("stack_virtual_base", ctypes.c_uint64),
                ("stack_page_count", ctypes.c_uint64),
                ("launch_generation", ctypes.c_uint64),
                ("apic_id", ctypes.c_uint32),
                ("owner_id", ctypes.c_uint32),
                ("virtual_address_bits", ctypes.c_uint32),
                ("flags", ctypes.c_uint32),
                ("reserved", ctypes.c_uint32),
                ("reserved2", ctypes.c_uint32),
            ]
        class Mapping(ctypes.Structure):
            _fields_ = [
                ("virtual_base", ctypes.c_uint64), ("physical_base", ctypes.c_uint64),
                ("page_count", ctypes.c_uint64), ("owner_id", ctypes.c_uint32),
                ("map_flags", ctypes.c_uint32), ("flags", ctypes.c_uint32),
                ("reserved", ctypes.c_uint32),
            ]
        cls.ResolverContext = ResolverContext
        cls.ApertureRow = ApertureRow
        cls.GuardRange = GuardRange
        cls.EditContext = EditContext
        cls.CommitContext = CommitContext
        cls.EditPlan = EditPlan
        cls.PagingInfo = PagingInfo
        cls.RootSetInfo = RootSetInfo
        cls.RootDescriptor = RootDescriptor
        cls.SpaceInfo = SpaceInfo
        cls.SpaceContext = SpaceContext
        cls.Mapping = Mapping

        lib = cls.library
        symbols = {
            "interrupts": ("paging_aperture_host_if_enabled", ctypes.c_uint32),
            "root_set": ("paging_aperture_host_root_set_status", ctypes.c_uint32),
            "manifest_success": ("paging_aperture_host_manifest_success", ctypes.c_uint64),
            "manifest_fingerprint": ("paging_aperture_host_manifest_fingerprint", ctypes.c_uint64),
            "manifest_generation": ("paging_alias_manifest_generation", ctypes.c_uint64),
            "manifest_count": ("paging_alias_manifest_count", ctypes.c_uint32),
            "manifest_find_success": ("paging_aperture_host_manifest_find_success", ctypes.c_uint64),
            "manifest_find_slot": ("paging_aperture_host_manifest_find_slot", ctypes.c_uint64),
            "walk_present": ("paging_guard_host_walk_present_va", ctypes.c_uint64),
            "walk_present_pa": ("paging_guard_host_walk_present_pa", ctypes.c_uint64),
            "pair_status": ("paging_guard_host_pair_status", ctypes.c_uint32),
            "ledger_status": ("paging_guard_host_ledger_status", ctypes.c_uint32),
            "lock_owned": ("paging_guard_host_lock_owned", ctypes.c_uint32),
            "lock_available": ("paging_guard_host_lock_available", ctypes.c_uint32),
        }
        for attr, (name, kind) in symbols.items():
            setattr(cls, attr + "_word", kind.in_dll(lib, name))
        cls.ap_state = ctypes.c_uint32.in_dll(lib, "paging_aperture_registry_state")
        cls.ap_count = ctypes.c_uint32.in_dll(lib, "paging_aperture_registry_count")
        cls.ap_token = ctypes.c_uint64.in_dll(lib, "paging_aperture_token_counter")
        cls.ap_rows = (ApertureRow * 16).in_dll(lib, "paging_aperture_registry_rows")
        cls.guard_state = ctypes.c_uint32.in_dll(lib, "paging_guard_registry_state")
        cls.guard_count = ctypes.c_uint32.in_dll(lib, "paging_guard_registry_count")
        cls.guard_generation = ctypes.c_uint64.in_dll(lib, "paging_guard_registry_generation")
        cls.guard_rows = (GuardRange * MAX_RANGES).in_dll(lib, "paging_guard_registry_rows")
        cls.manifest_hash = (ctypes.c_uint64 * 65_536).in_dll(lib, "paging_alias_manifest_hash")

    def setUp(self):
        self.interrupts_word.value = 0
        self.root_set_word.value = 1
        self.manifest_success_word.value = 1
        self.manifest_fingerprint_word.value = 0x12345678
        self.manifest_generation_word.value = 7
        self.manifest_count_word.value = 8
        self.manifest_find_success_word.value = 1
        self.manifest_find_slot_word.value = 5
        self.walk_present_word.value = 0
        self.walk_present_pa_word.value = 0x9000
        ctypes.memset(ctypes.addressof(self.manifest_hash), 0, ctypes.sizeof(self.manifest_hash))
        self.pair_status_word.value = 0
        self.ledger_status_word.value = 0
        self.lock_owned_word.value = 0
        self.lock_available_word.value = 1
        self.ap_state.value = 0
        self.ap_count.value = 0
        self.ap_token.value = 0
        for index in range(16):
            self.ap_rows[index] = self.ApertureRow()
        self.guard_state.value = 0
        self.guard_count.value = 0
        self.guard_generation.value = 0
        for index in range(MAX_RANGES):
            self.guard_rows[index] = self.GuardRange()

        self.target = self.PagingInfo()
        self.target.flags = 1
        self.target.root_physical = 0x3000
        self.target.physical_address_bits = 48
        self.target.virtual_address_bits = 48
        self.target.level_count = 4
        self.descriptors = (self.RootDescriptor * 1)()
        self.descriptors[0] = self.RootDescriptor(
            ctypes.addressof(self.target), 1, 0, 2, 0,
            1 | 4, 0,
        )
        self.root_set = self.RootSetInfo(
            7, 1, 1, 0, 7, ctypes.addressof(self.descriptors), 0,
        )
        self.space = self.SpaceInfo()
        self.space.flags = 1 | 2 | 8
        self.space.root_physical = 0x3000
        self.space.generation = 4
        self.space.mapping_capacity = 1
        self.space.level_count = 4
        self.space.physical_address_bits = 48
        self.context = self.SpaceContext()
        self.context.target_paging_info = ctypes.addressof(self.target)
        self.context.table_resolver = 1
        self.context.table_owner_validator = 2
        self.context.target_validator = 3
        self.context.serialization_lock = 0x8000
        self.context.flags = 1
        self.mapping = None

    def call_reserve(self, base=0x40000000):
        result = self.reserve(
            ctypes.addressof(self.root_set),
            ctypes.addressof(self.space),
            ctypes.addressof(self.context),
            base,
        )
        return int(result.status), int(result.capability)

    def publish_aperture_rows(self, rows, token=8):
        self.ap_state.value = 1
        self.ap_count.value = len(rows)
        self.ap_token.value = token
        for index, row in enumerate(rows):
            self.ap_rows[index] = row

    def aperture_row(self, **changes):
        manifest_hash = (ctypes.c_uint64 * 65_536).in_dll(
            self.library, "paging_alias_manifest_hash"
        )
        values = dict(
            root_physical=0x3000,
            root_set_pointer=ctypes.addressof(self.root_set),
            root_generation=4,
            root_set_generation=7,
            manifest_generation=7,
            manifest_fingerprint=0x12345678,
            manifest_hash=ctypes.addressof(manifest_hash),
            virtual_base=0x40000000,
            virtual_end=0x50000000,
            capability=1,
            manifest_count=8,
            virtual_address_bits=48,
            flags=1,
            reserved=0,
        )
        values.update(changes)
        return self.ApertureRow(**values)

    def make_commit_context(self, capability=1, space_pointer=None):
        self.edit_context = self.EditContext(
            ctypes.addressof(self.target), 1, 2, 3, 4, 2, 1, capability
        )
        self.commit_context = self.CommitContext(
            ctypes.addressof(self.edit_context), 0, 1, 2, 3, 4, 0x8000,
            1, 2, ctypes.addressof(self.space) if space_pointer is None else space_pointer,
            0, 0, 0, 0,
        )
        self.edit_plan = self.EditPlan()
        self.edit_plan.virtual_address = 0x40000000 + 5 * PAGE
        self.edit_plan.physical_address = 0x9000
        self.edit_plan.map_flags = 4
        self.edit_plan.owner_id = 2
        self.edit_plan.root_physical = self.space.root_physical

    def call_verify(self, capability=1):
        return int(self.verify(
            ctypes.addressof(self.root_set),
            ctypes.addressof(self.space),
            ctypes.addressof(self.context),
            capability,
        ))

    def make_resolver_context(self, flags=2, **changes):
        values = dict(
            root_set_info=ctypes.addressof(self.root_set),
            root_physical=0x3000,
            root_generation=4,
            root_set_generation=7,
            manifest_generation=7,
            capability=1,
            flags=flags,
            reserved=0,
        )
        values.update(changes)
        self.resolver_context = self.ResolverContext(**values)

    def call_table_resolver(self, table_page=0x9000):
        return int(self.table_resolver(table_page, ctypes.addressof(self.resolver_context)))

    def call_authorize_commit(self):
        return int(self.authorize_commit(
            ctypes.addressof(self.commit_context),
            ctypes.addressof(self.edit_plan),
        ))

    def call_release(self, capability=1):
        return int(self.release(
            ctypes.addressof(self.root_set),
            ctypes.addressof(self.space),
            ctypes.addressof(self.context),
            capability,
        ))

    def test_verify_scans_manifest_slots_and_promotes_building_to_verified(self):
        self.manifest_hash[0] = 0x9001
        self.publish_aperture_rows([self.aperture_row(flags=2)], token=1)
        self.walk_present_word.value = 0x40000000
        self.walk_present_pa_word.value = 0x9000
        self.assertEqual(self.call_verify(), 0)
        self.assertEqual(self.ap_rows[0].flags, 3)
        self.assertEqual(self.ap_state.value, 1)
        self.assertEqual(self.lock_owned_word.value, 0)
        self.assertEqual(self.call_verify(), 0)
        self.assertEqual(self.ap_rows[0].flags, 3)

    def test_verify_rejects_wrong_leaf_mapping_and_invalid_manifest_entry(self):
        self.manifest_hash[0] = 0x9001
        self.publish_aperture_rows([self.aperture_row(flags=2)], token=1)
        self.walk_present_word.value = 0x40000000
        self.walk_present_pa_word.value = 0xA000
        self.assertEqual(self.call_verify(), 57)

        self.ap_state.value = 0
        self.ap_count.value = 0
        self.ap_token.value = 0
        self.ap_rows[0] = self.ApertureRow()
        ctypes.memset(ctypes.addressof(self.manifest_hash), 0, ctypes.sizeof(self.manifest_hash))
        self.manifest_hash[0] = 1
        self.walk_present_word.value = 0
        self.walk_present_pa_word.value = 0x9000
        self.publish_aperture_rows([self.aperture_row(flags=2)], token=1)
        self.assertEqual(self.call_verify(), 57)

    def test_verify_requires_disabled_interrupts_lock_and_valid_root_context(self):
        self.publish_aperture_rows([self.aperture_row(flags=2)], token=1)
        self.interrupts_word.value = 1
        self.assertEqual(self.call_verify(), 46)
        self.interrupts_word.value = 0
        self.lock_available_word.value = 0
        self.assertEqual(self.call_verify(), 47)
        self.lock_available_word.value = 1
        self.root_set_word.value = 0
        self.assertEqual(self.call_verify(), 49)
        self.root_set_word.value = 1
        self.pair_status_word.value = 1
        self.assertEqual(self.call_verify(), 48)
        self.pair_status_word.value = 0
        self.ledger_status_word.value = 1
        self.assertEqual(self.call_verify(), 48)
        self.assertEqual(self.lock_owned_word.value, 0)

    def test_verify_requires_building_or_verified_exact_capability(self):
        self.publish_aperture_rows([self.aperture_row(flags=1)], token=1)
        self.assertEqual(self.call_verify(), 56)
        self.ap_rows[0].flags = 2
        self.assertEqual(self.call_verify(capability=2), 56)

    def test_table_resolver_returns_exact_verified_alias_and_releases_acquired_lock(self):
        self.publish_aperture_rows([self.aperture_row(flags=3)], token=1)
        self.make_resolver_context(flags=2)
        self.manifest_find_slot_word.value = 5
        self.lock_owned_word.value = 0
        self.assertEqual(self.call_table_resolver(), 0x40000000 + 5 * PAGE)
        self.assertEqual(self.lock_owned_word.value, 0)

    def test_table_resolver_borrows_bound_lock_and_requires_owned_verifying_lock(self):
        self.publish_aperture_rows([self.aperture_row(flags=3)], token=1)
        self.make_resolver_context(flags=2)
        self.lock_owned_word.value = 1
        self.assertEqual(self.call_table_resolver(), 0x40000000 + 5 * PAGE)
        self.assertEqual(self.lock_owned_word.value, 1)
        self.make_resolver_context(flags=1)
        self.lock_owned_word.value = 0
        self.assertEqual(self.call_table_resolver(), 0)
        self.lock_owned_word.value = 1
        self.assertEqual(self.call_table_resolver(), 0x40000000 + 5 * PAGE)
        self.assertEqual(self.lock_owned_word.value, 1)

    def test_table_resolver_rejects_stale_identity_unverified_rows_and_bad_slots(self):
        self.publish_aperture_rows([self.aperture_row(flags=3)], token=1)
        self.make_resolver_context(flags=2)
        self.ap_rows[0].flags = 2
        self.assertEqual(self.call_table_resolver(), 0)
        self.ap_rows[0].flags = 3
        self.resolver_context.root_generation = 5
        self.assertEqual(self.call_table_resolver(), 0)
        self.resolver_context.root_generation = 4
        self.manifest_find_success_word.value = 0
        self.assertEqual(self.call_table_resolver(), 0)
        self.manifest_find_success_word.value = 1
        self.manifest_find_slot_word.value = 65_536
        self.assertEqual(self.call_table_resolver(), 0)

    def test_commit_promotes_reserved_capability_to_building_and_is_idempotent(self):
        self.assertEqual(self.call_reserve(), (0, 1))
        self.make_commit_context()
        self.lock_owned_word.value = 1
        self.assertEqual(self.call_authorize_commit(), 0)
        self.assertEqual(self.ap_rows[0].flags, 2)
        self.assertEqual(self.ap_state.value, 1)
        self.assertEqual(self.lock_owned_word.value, 1)
        self.assertEqual(self.call_authorize_commit(), 0)
        self.assertEqual(self.ap_rows[0].flags, 2)

    def test_ordinary_commit_without_aperture_token_is_unrestricted(self):
        self.make_commit_context(capability=0, space_pointer=0)
        self.assertEqual(self.call_authorize_commit(), 0)
        self.commit_context.reserved = ctypes.addressof(self.space)
        self.assertEqual(self.call_authorize_commit(), 56)

    def test_commit_requires_owned_lock_inactive_space_and_root_binding(self):
        self.assertEqual(self.call_reserve(), (0, 1))
        self.make_commit_context()
        self.assertEqual(self.call_authorize_commit(), 56)
        self.lock_owned_word.value = 1
        self.edit_plan.root_physical = 0x4000
        self.assertEqual(self.call_authorize_commit(), 56)
        self.edit_plan.root_physical = 0x3000
        self.space.flags = 1 | 8
        self.assertEqual(self.call_authorize_commit(), 56)
        self.space.flags = 1 | 2 | 8
        self.interrupts_word.value = 1
        self.assertEqual(self.call_authorize_commit(), 56)

    def test_commit_revalidates_row_generation_root_membership_and_manifest(self):
        self.assertEqual(self.call_reserve(), (0, 1))
        self.make_commit_context()
        self.lock_owned_word.value = 1
        self.ap_rows[0].root_generation = 5
        self.assertEqual(self.call_authorize_commit(), 56)
        self.ap_rows[0].root_generation = 4
        self.manifest_fingerprint_word.value = 0x87654321
        self.assertEqual(self.call_authorize_commit(), 56)
        self.manifest_fingerprint_word.value = 0x12345678
        self.manifest_generation_word.value = 8
        self.assertEqual(self.call_authorize_commit(), 56)
        self.manifest_generation_word.value = 7
        self.descriptors[0].flags = 1 | 2
        self.assertEqual(self.call_authorize_commit(), 56)

    def test_commit_rejects_nonmatching_manifest_slot_and_nonbuildable_row_state(self):
        self.assertEqual(self.call_reserve(), (0, 1))
        self.make_commit_context()
        self.lock_owned_word.value = 1
        self.manifest_find_slot_word.value = 4
        self.assertEqual(self.call_authorize_commit(), 56)
        self.manifest_find_slot_word.value = 5
        self.ap_rows[0].flags = 3
        self.assertEqual(self.call_authorize_commit(), 56)

    def test_release_removes_matching_row_and_clears_empty_registry(self):
        self.publish_aperture_rows([self.aperture_row()], token=1)
        self.assertEqual(self.call_release(), 0)
        self.assertEqual((self.ap_state.value, self.ap_count.value, self.ap_token.value), (0, 0, 1))
        self.assertEqual(self.ap_rows[0].capability, 0)
        self.assertEqual(self.lock_owned_word.value, 0)

    def test_release_compacts_other_root_rows_and_preserves_registry(self):
        first = self.aperture_row()
        second = self.aperture_row(root_physical=0x4000, capability=2,
                                   virtual_base=0x60000000, virtual_end=0x70000000)
        self.publish_aperture_rows([first, second], token=2)
        self.assertEqual(self.call_release(1), 0)
        self.assertEqual(self.ap_count.value, 1)
        self.assertEqual(self.ap_state.value, 1)
        self.assertEqual(self.ap_rows[0].root_physical, 0x4000)
        self.assertEqual(self.ap_rows[0].capability, 2)

    def test_release_requires_exact_capability_and_active_inactive_root(self):
        self.publish_aperture_rows([self.aperture_row()], token=1)
        self.assertEqual(self.call_release(2), 56)
        self.descriptors[0].flags = 1 | 2
        self.assertEqual(self.call_release(1), 49)
        self.assertEqual(self.ap_count.value, 1)

    def test_release_refuses_ledger_overlap_and_present_page(self):
        self.publish_aperture_rows([self.aperture_row()], token=1)
        self.mapping = (self.Mapping * 1)()
        self.mapping[0] = self.Mapping(0x41000000, 0x8000, 1, 2, 0x1f, 1, 0)
        self.space.mapping_count = 1
        self.space.mappings_pointer = ctypes.addressof(self.mapping)
        self.assertEqual(self.call_release(), 53)

        self.space.mapping_count = 0
        self.space.mappings_pointer = 0
        self.walk_present_word.value = 0x40000000 + 5 * PAGE
        self.assertEqual(self.call_release(), 52)
        self.assertEqual(self.ap_count.value, 1)


    def test_authorize_plan_accepts_only_exact_manifest_leaf_and_slot(self):
        self.assertEqual(self.call_reserve(), (0, 1))
        class EditContext(ctypes.Structure):
            _fields_ = [
                ("paging_info", ctypes.c_uint64),
                ("table_resolver", ctypes.c_uint64),
                ("resolver_cookie", ctypes.c_uint64),
                ("target_validator", ctypes.c_uint64),
                ("target_cookie", ctypes.c_uint64),
                ("target_owner_id", ctypes.c_uint32),
                ("flags", ctypes.c_uint32),
                ("reserved", ctypes.c_uint64),
            ]
        edit = EditContext(
            ctypes.addressof(self.target), 1, 2, 3, 4, 2, 0, 1
        )
        authorize = self.library.paging_aperture_authorize_plan
        authorize.argtypes = [
            ctypes.c_uint64, ctypes.c_uint64, ctypes.c_uint64,
            ctypes.c_uint32, ctypes.c_uint64
        ]
        authorize.restype = ctypes.c_uint32
        base = 0x40000000 + 5 * PAGE
        self.assertEqual(authorize(ctypes.addressof(edit), base, 0x9000, 4, PAGE), 0)
        self.manifest_find_slot_word.value = 4
        self.assertEqual(authorize(ctypes.addressof(edit), base, 0x9000, 4, PAGE), 53)
        self.manifest_find_slot_word.value = 5
        self.assertEqual(authorize(ctypes.addressof(edit), base - PAGE, 0x9000, 4, PAGE), 53)
        self.assertEqual(authorize(ctypes.addressof(edit), base, 0x9000, 0, PAGE), 53)
        self.assertEqual(authorize(ctypes.addressof(edit), base, 0x9000, 4, 2 * PAGE), 53)

    def test_authorize_plan_rejects_bad_identity_manifest_and_registry_state(self):
        self.assertEqual(self.call_reserve(), (0, 1))
        class EditContext(ctypes.Structure):
            _fields_ = [
                ("paging_info", ctypes.c_uint64),
                ("table_resolver", ctypes.c_uint64),
                ("resolver_cookie", ctypes.c_uint64),
                ("target_validator", ctypes.c_uint64),
                ("target_cookie", ctypes.c_uint64),
                ("target_owner_id", ctypes.c_uint32),
                ("flags", ctypes.c_uint32),
                ("reserved", ctypes.c_uint64),
            ]
        edit = EditContext(ctypes.addressof(self.target), 1, 2, 3, 4, 2, 0, 1)
        authorize = self.library.paging_aperture_authorize_plan
        authorize.argtypes = [ctypes.c_uint64, ctypes.c_uint64, ctypes.c_uint64, ctypes.c_uint32, ctypes.c_uint64]
        authorize.restype = ctypes.c_uint32
        base = 0x40000000 + 5 * PAGE

        edit.target_owner_id = 1
        self.assertEqual(authorize(ctypes.addressof(edit), base, 0x9000, 4, PAGE), 53)
        edit.target_owner_id = 2
        edit.reserved = 2
        self.assertEqual(authorize(ctypes.addressof(edit), base, 0x9000, 4, PAGE), 53)
        edit.reserved = 1
        self.manifest_generation_word.value = 8
        self.assertEqual(authorize(ctypes.addressof(edit), base, 0x9000, 4, PAGE), 53)
        self.manifest_generation_word.value = 7
        self.manifest_find_success_word.value = 0
        self.assertEqual(authorize(ctypes.addressof(edit), base, 0x9000, 4, PAGE), 53)
        self.manifest_find_success_word.value = 1
        self.ap_state.value = 2
        self.assertEqual(authorize(ctypes.addressof(edit), base, 0x9000, 4, PAGE), 53)

    def test_reserve_publishes_capability_and_root_scoped_row(self):
        status, capability = self.call_reserve()
        self.assertEqual((status, capability), (0, 1))
        self.assertEqual((self.ap_state.value, self.ap_count.value, self.ap_token.value), (1, 1, 1))
        row = self.ap_rows[0]
        self.assertEqual((row.root_physical, row.root_set_pointer, row.root_generation,
                          row.root_set_generation, row.manifest_generation,
                          row.virtual_base, row.virtual_end, row.capability,
                          row.manifest_count, row.virtual_address_bits, row.flags),
                         (0x3000, ctypes.addressof(self.root_set), 4, 7, 7,
                          0x40000000, 0x50000000, 1, 8, 48, 1))
        self.assertEqual(self.lock_owned_word.value, 0)

    def test_input_range_interrupt_and_lock_failures_preserve_empty_registry(self):
        self.assertEqual(self.call_reserve(0x40001000), (51, 0))
        self.interrupts_word.value = 1
        self.assertEqual(self.call_reserve(), (46, 0))
        self.interrupts_word.value = 0
        self.lock_available_word.value = 0
        self.assertEqual(self.call_reserve(), (47, 0))
        self.assertEqual(self.ap_count.value, 0)

    def test_root_set_space_and_ledger_validation_errors(self):
        self.root_set_word.value = 0
        self.assertEqual(self.call_reserve(), (49, 0))
        self.root_set_word.value = 1
        self.pair_status_word.value = 1
        self.assertEqual(self.call_reserve(), (48, 0))
        self.pair_status_word.value = 0
        self.space.flags = 1 | 8
        self.assertEqual(self.call_reserve(), (48, 0))
        self.space.flags = 1 | 2 | 8
        self.ledger_status_word.value = 1
        self.assertEqual(self.call_reserve(), (48, 0))

    def test_manifest_generation_validation_and_capacity_errors(self):
        self.manifest_generation_word.value = 8
        self.assertEqual(self.call_reserve(), (50, 0))
        self.manifest_generation_word.value = 7
        self.manifest_success_word.value = 0
        self.assertEqual(self.call_reserve(), (50, 0))
        self.manifest_success_word.value = 1
        self.manifest_count_word.value = 0
        self.assertEqual(self.call_reserve(), (50, 0))

    def test_mapped_page_and_lifecycle_ledger_overlap_are_rejected(self):
        self.walk_present_word.value = 0x40000000 + 9 * PAGE
        self.assertEqual(self.call_reserve(), (52, 0))
        self.walk_present_word.value = 0
        self.mapping = (self.Mapping * 1)()
        self.mapping[0] = self.Mapping(0x41000000, 0x8000, 1, 2, 0x1f, 1, 0)
        self.space.mapping_count = 1
        self.space.mappings_pointer = ctypes.addressof(self.mapping)
        self.assertEqual(self.call_reserve(), (53, 0))

    def test_guard_conflict_and_existing_aperture_conflict_are_rejected(self):
        self.guard_state.value = 1
        self.guard_count.value = 1
        self.guard_generation.value = 1
        self.guard_rows[0] = self.GuardRange(
            0x3000, 0x40000000, 0x40001000, 1, 1, 1, 1, 48, 1, 0, 0
        )
        self.assertEqual(self.call_reserve(), (53, 0))

        self.guard_state.value = 0
        self.guard_count.value = 0
        self.guard_generation.value = 0
        self.ap_state.value = 1
        self.ap_count.value = 1
        self.ap_token.value = 1
        manifest_hash = (ctypes.c_uint64 * 65_536).in_dll(self.library, "paging_alias_manifest_hash")
        self.ap_rows[0] = self.ApertureRow(
            0x3000, 0x8000, 4, 7, 7, 0x1234, ctypes.addressof(manifest_hash),
            0x40000000, 0x50000000, 1, 8, 48, 1, 0
        )
        self.assertEqual(self.call_reserve(), (53, 0))

    def test_capacity_and_token_exhaustion_are_rejected(self):
        self.ap_state.value = 1
        self.ap_count.value = 16
        self.ap_token.value = 16
        manifest_hash = (ctypes.c_uint64 * 65_536).in_dll(self.library, "paging_alias_manifest_hash")
        for index in range(16):
            base = 0x10000000 + index * 0x10000000
            self.ap_rows[index] = self.ApertureRow(
                0x1000 + index * 0x1000, 0x8000, 1, 7, 7, 0x1000 + index,
                ctypes.addressof(manifest_hash), base, base + 0x10000000,
                index + 1, 8, 48, 1, 0,
            )
        self.assertEqual(self.call_reserve(), (54, 0))
        self.ap_state.value = 0
        self.ap_count.value = 0
        self.ap_token.value = U64_MAX
        self.assertEqual(self.call_reserve(), (54, 0))



class RustApertureRegistryValidationTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.library = rust_harness.load()
        cls.validate = None
        if cls.library is None:
            return
        cls.validate = cls.library.paging_aperture_registry_validate_internal
        cls.validate.argtypes = []
        cls.validate.restype = ctypes.c_uint32
        cls.root_has_reservation = cls.library.paging_aperture_root_has_reservation
        cls.root_has_reservation.argtypes = [ctypes.c_uint64]
        cls.root_has_reservation.restype = ctypes.c_uint32
        cls.check = cls.library.paging_aperture_check_range
        cls.check.argtypes = [ctypes.c_uint64, ctypes.c_uint64, ctypes.c_uint64]
        cls.check.restype = ctypes.c_uint32
        cls.check = cls.library.paging_aperture_check_range
        cls.check.argtypes = [ctypes.c_uint64, ctypes.c_uint64, ctypes.c_uint64]
        cls.check.restype = ctypes.c_uint32

        class Row(ctypes.Structure):
            _fields_ = [
                ("root_physical", ctypes.c_uint64),
                ("root_set_pointer", ctypes.c_uint64),
                ("root_generation", ctypes.c_uint64),
                ("root_set_generation", ctypes.c_uint64),
                ("manifest_generation", ctypes.c_uint64),
                ("manifest_fingerprint", ctypes.c_uint64),
                ("manifest_hash", ctypes.c_uint64),
                ("virtual_base", ctypes.c_uint64),
                ("virtual_end", ctypes.c_uint64),
                ("capability", ctypes.c_uint64),
                ("manifest_count", ctypes.c_uint32),
                ("virtual_address_bits", ctypes.c_uint32),
                ("flags", ctypes.c_uint32),
                ("reserved", ctypes.c_uint32),
            ]
        cls.Row = Row
        cls.state = ctypes.c_uint32.in_dll(cls.library, "paging_aperture_registry_state")
        cls.count = ctypes.c_uint32.in_dll(cls.library, "paging_aperture_registry_count")
        cls.token = ctypes.c_uint64.in_dll(cls.library, "paging_aperture_token_counter")
        cls.rows = (Row * 16).in_dll(cls.library, "paging_aperture_registry_rows")
        cls.manifest_hash = (ctypes.c_uint64 * 65_536).in_dll(
            cls.library, "paging_alias_manifest_hash"
        )
        cls.manifest_address = ctypes.addressof(cls.manifest_hash)

    def setUp(self):
        if self.validate is None:
            self.skipTest("native x86-64 Linux Rust host harness is required")
        self.state.value = 0
        self.count.value = 0
        self.token.value = 0
        for index in range(16):
            self.rows[index] = self.Row()

    def valid_row(self, **changes):
        values = dict(
            root_physical=0x1000,
            root_set_pointer=0x8000,
            root_generation=4,
            root_set_generation=7,
            manifest_generation=7,
            manifest_fingerprint=0x12345678,
            manifest_hash=self.manifest_address,
            virtual_base=0x40000000,
            virtual_end=0x50000000,
            capability=1,
            manifest_count=8,
            virtual_address_bits=48,
            flags=1,
            reserved=0,
        )
        values.update(changes)
        return self.Row(**values)

    def publish(self, rows, token=8):
        self.state.value = 1
        self.count.value = len(rows)
        self.token.value = token
        for index, row in enumerate(rows):
            self.rows[index] = row

    def test_empty_registry_and_nonmatching_root_are_clear(self):
        self.assertEqual(self.check(0x1000, 0x40000000, 0x1000), 0)
        self.publish([self.valid_row()])
        self.assertEqual(self.check(0x2000, 0x40000000, 0x1000), 0)

    def test_partial_and_full_overlap_are_rejected_but_adjacent_ranges_are_clear(self):
        self.publish([self.valid_row()])
        self.assertEqual(self.check(0x1000, 0x40000000, 0x1000), 53)
        self.assertEqual(self.check(0x1000, 0x3FFFF000, 0x2000), 53)
        self.assertEqual(self.check(0x1000, 0x4FFFF000, 0x2000), 53)
        self.assertEqual(self.check(0x1000, 0x3FFF0000, 0x10000), 0)
        self.assertEqual(self.check(0x1000, 0x50000000, 0x1000), 0)

    def test_invalid_query_and_wrapping_interval_return_input_error(self):
        for root, base, length in (
            (0, 0x40000000, 0x1000),
            (0x1001, 0x40000000, 0x1000),
            (0x1000, 0x40000000, 0),
            (0x1000, U64_MAX - 0x7ff, 0x1000),
        ):
            with self.subTest(root=root, base=base, length=length):
                self.assertEqual(self.check(root, base, length), 45)

    def test_busy_and_corrupt_registries_return_registry_error(self):
        self.state.value = 2
        self.assertEqual(self.check(0x1000, 0x40000000, 0x1000), 55)
        self.publish([self.valid_row(manifest_hash=self.manifest_address + 8)])
        self.assertEqual(self.check(0x1000, 0x40000000, 0x1000), 55)

    def test_root_query_distinguishes_clear_reserved_and_corrupt(self):
        self.assertEqual(self.root_has_reservation(0), 2)
        self.assertEqual(self.root_has_reservation(0x1001), 2)
        self.assertEqual(self.root_has_reservation(0x1000), 0)
        self.publish([self.valid_row(root_physical=0x2000)])
        self.assertEqual(self.root_has_reservation(0x1000), 0)
        self.assertEqual(self.root_has_reservation(0x2000), 1)
        self.state.value = 2
        self.assertEqual(self.root_has_reservation(0x2000), 2)

    def test_empty_registry_requires_zero_count(self):
        self.assertEqual(self.validate(), 1)
        self.count.value = 1
        self.assertEqual(self.validate(), 0)

    def test_valid_row_and_all_supported_row_states(self):
        for state in (1, 2, 3):
            with self.subTest(state=state):
                self.publish([self.valid_row(flags=state)])
                self.assertEqual(self.validate(), 1)

    def test_same_root_ranges_must_be_disjoint_but_roots_are_scoped(self):
        first = self.valid_row()
        adjacent = self.valid_row(
            virtual_base=0x50000000, virtual_end=0x60000000, capability=2
        )
        self.publish([first, adjacent], token=2)
        self.assertEqual(self.validate(), 1)

        overlap = self.valid_row(
            virtual_base=0x48000000, virtual_end=0x58000000, capability=2
        )
        self.publish([first, overlap], token=2)
        self.assertEqual(self.validate(), 0)

        other_root = self.valid_row(root_physical=0x2000, capability=2)
        self.publish([first, other_root], token=2)
        self.assertEqual(self.validate(), 1)

    def test_duplicate_capabilities_are_rejected_across_roots(self):
        self.publish([
            self.valid_row(),
            self.valid_row(root_physical=0x2000, virtual_base=0x60000000,
                           virtual_end=0x70000000),
        ])
        self.assertEqual(self.validate(), 0)

    def test_invalid_state_count_and_corrupt_rows_fail_closed(self):
        self.state.value = 2
        self.assertEqual(self.validate(), 0)
        self.state.value = 1
        self.count.value = 17
        self.assertEqual(self.validate(), 0)

        invalid_rows = (
            {"root_set_pointer": 0},
            {"root_set_pointer": 0x8001},
            {"root_physical": 0},
            {"root_physical": 0x1001},
            {"root_generation": 0},
            {"root_set_generation": 0},
            {"root_set_generation": 8},
            {"manifest_generation": 6},
            {"manifest_hash": self.manifest_address + 64},
            {"virtual_base": 0x40001000},
            {"virtual_end": 0x50001000},
            {"capability": 0},
            {"capability": 9},
            {"manifest_count": 0},
            {"manifest_count": 32769},
            {"virtual_address_bits": 49},
            {"flags": 0},
            {"flags": 4},
            {"reserved": 1},
            {"virtual_base": 0x0000800000000000,
             "virtual_end": 0x0000800010000000},
            {"virtual_base": U64_MAX - 0x7ffffff,
             "virtual_end": 0},
        )
        for changes in invalid_rows:
            with self.subTest(changes=changes):
                self.publish([self.valid_row(**changes)])
                self.assertEqual(self.validate(), 0)


class GuardSourceContractTests(unittest.TestCase):
    def test_guard_request_and_registry_abis_are_fixed(self) -> None:
        self.assertIn("fn paging_guard_canonical_range(", GUARD_CANONICAL_RUST)
        self.assertIn("PAGING_GUARD_RESERVATION_size != 56", PAGING_ABI)
        self.assertIn("PAGING_GUARD_RANGE_size != 64", PAGING_ABI)
        for symbol in (
            "paging_guard_registry_validate_internal",
            "paging_guard_validate_registry",
            "paging_guard_forget_root",
            "paging_guard_reserve",
            "paging_guard_release",
            "paging_guard_check_range",
        ):
            self.assertIn(f"fn {symbol}(", GUARD_REGISTRY_RUST)
        for symbol in (
            "paging_guard_registry_state",
            "paging_guard_registry_count",
            "paging_guard_registry_generation",
            "paging_guard_registry_rows",
        ):
            self.assertIn(f"pub static mut {symbol}", GUARD_REGISTRY_RUST)
        self.assertIn("PAGING_ERROR_GUARD_RESERVED 27", PAGING_INC)
        self.assertIn("PAGING_ERROR_GUARD_REGISTRY 28", PAGING_INC)
        self.assertIn("AP_TRAMPOLINE_RESOURCE_STATUS_GUARD       15", AP_ABI)

    def test_aperture_registry_operations_are_rust_exports(self) -> None:
        for symbol in (
            "paging_aperture_registry_validate_internal",
            "paging_aperture_check_range",
            "paging_aperture_root_has_reservation",
            "paging_aperture_reserve",
            "paging_aperture_release",
            "paging_aperture_authorize_plan",
            "paging_aperture_authorize_commit",
            "paging_aperture_verify",
            "paging_aperture_table_resolver",
        ):
            self.assertIn(f"fn {symbol}(", APERTURE_REGISTRY_RUST)
        for symbol in (
            "paging_aperture_registry_state",
            "paging_aperture_registry_count",
            "paging_aperture_token_counter",
            "paging_aperture_registry_rows",
        ):
            self.assertIn(f"pub static mut {symbol}", APERTURE_REGISTRY_RUST)
        self.assertIn("size_of::<PagingApertureRow>() == 96", APERTURE_REGISTRY_RUST)

    def test_reserve_release_and_fail_closed_reader_are_rust_exports(self) -> None:
        for symbol in (
            "paging_guard_reserve",
            "paging_guard_release",
            "paging_guard_check_range",
            "paging_guard_forget_root",
        ):
            self.assertIn(f"fn {symbol}(", GUARD_REGISTRY_RUST)

    def test_guard_metadata_operations_preserve_required_activation_flush_state(self) -> None:
        reserve_start = GUARD_REGISTRY_RUST.index("pub unsafe extern \"sysv64\" fn paging_guard_reserve")
        release_start = GUARD_REGISTRY_RUST.index("pub unsafe extern \"sysv64\" fn paging_guard_release")
        self.assertLess(reserve_start, release_start)
        self.assertIn("const SPACE_FLAGS_REJECTED", GUARD_REGISTRY_RUST)
        rejected_mask = GUARD_REGISTRY_RUST[
            GUARD_REGISTRY_RUST.index("const SPACE_FLAGS_REJECTED") :
            GUARD_REGISTRY_RUST.index("fn aligned_record")
        ]
        self.assertNotIn("PAGING_SPACE_FLAG_TLB_FLUSH_REQUIRED", rejected_mask)

    def test_ap_mapper_reserves_before_callbacks_and_releases_after_unmap(self) -> None:
        mapper = AP_RESOURCES[AP_RESOURCES.index("ap_trampoline_resources_map_entry:") : AP_RESOURCES.index("; Validate and zero both AP resource extents")]
        self.assertLess(mapper.index("call paging_guard_reserve"), mapper.index("call qword [rbx + AP_TRAMPOLINE_MAP_ADAPTER_CONTEXT.map_page]"))
        rollback = AP_RESOURCES[AP_RESOURCES.index("ap_trampoline_resources_map_rollback_internal:") : AP_RESOURCES.index("; ap_trampoline_resources_map(")]
        self.assertLess(rollback.index(".rollback_done:"), rollback.index("call paging_guard_release"))
        self.assertIn("AP_TRAMPOLINE_RESOURCE_STATUS_GUARD", rollback)
        self.assertIn("PAGING_GUARD_RESERVATION_size / 8", mapper)

    def test_guard_release_only_rollback_is_recoverable_without_unmap_rows(self) -> None:
        block = AP_RESOURCES[AP_RESOURCES.index(".map_resume_rollback_checks:") : AP_RESOURCES.index(".map_pending_validated:")]
        self.assertIn("cmp dword [r12 + AP_TRAMPOLINE_MAP_TRANSACTION.rollback_error], AP_TRAMPOLINE_RESOURCE_STATUS_GUARD", block)
        self.assertIn(".map_recover_rollback", block)

    def test_reserve_and_release_use_the_rust_ledger_predicate(self) -> None:
        self.assertEqual(GUARD_REGISTRY_RUST.count("paging_guard_ledger_range_absent("), 1)
        self.assertEqual(GUARD_REGISTRY_RUST.count("ledger_interval_is_absent("), 3)
        self.assertIn("fn paging_guard_ledger_range_absent(", GUARD_LEDGER_RUST)

    def test_test_is_wired_into_memory_group(self) -> None:
        self.assertEqual(MAKEFILE.count("python3 tools/test_paging_guard.py"), 1)
        pycompile_line = next(line for line in MAKEFILE.splitlines() if "python3 -m py_compile" in line)
        self.assertIn("tools/test_paging_guard.py", pycompile_line)


if __name__ == "__main__":
    unittest.main(verbosity=2)
