#!/usr/bin/env python3
"""Reference and source-contract tests for AP stack guard reservations.

These tests do not execute NASM or alter real page tables. They specify the
virtual-range policy and verify the assembly wiring that enforces it.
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

PAGING_SPACE = (ROOT / "kernel/mm/paging_space.asm").read_text(encoding="utf-8")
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


class GuardSourceContractTests(unittest.TestCase):
    def test_guard_request_and_registry_abis_are_fixed(self) -> None:
        self.assertIn("EXTERN paging_guard_canonical_range", PAGING_SPACE)
        self.assertNotIn("paging_guard_canonical_range:", PAGING_SPACE)
        self.assertIn("PAGING_GUARD_RESERVATION_size != 56", PAGING_ABI)
        self.assertIn("PAGING_GUARD_RANGE_size != 64", PAGING_ABI)
        self.assertIn("PAGING_ERROR_GUARD_RESERVED 27", PAGING_INC)
        self.assertIn("PAGING_ERROR_GUARD_REGISTRY 28", PAGING_INC)
        self.assertIn("AP_TRAMPOLINE_RESOURCE_STATUS_GUARD       15", AP_ABI)

    def test_reserve_release_and_fail_closed_reader_exist(self) -> None:
        for symbol in (
            "paging_guard_reserve:",
            "paging_guard_release:",
            "paging_guard_check_range:",
            "paging_guard_registry_validate_internal:",
            "paging_guard_forget_root:",
        ):
            self.assertIn(symbol, PAGING_SPACE)
        self.assertIn("mov dword [rel paging_guard_registry_state], 2", PAGING_SPACE)
        self.assertIn("PAGING_GUARD_REGISTRY_VALID", PAGING_SPACE)

    def test_guard_metadata_operations_preserve_required_activation_flush_state(self) -> None:
        reserve = PAGING_SPACE[
            PAGING_SPACE.index("paging_guard_reserve:") :
            PAGING_SPACE.index("paging_guard_release:")
        ]
        release_start = PAGING_SPACE.index("paging_guard_release:")
        release_end = PAGING_SPACE.index("paging_guard_validate_registry:", release_start)
        release = PAGING_SPACE[release_start:release_end]
        reserve_state_masks = [line for line in reserve.splitlines() if "test eax, (" in line]
        release_state_masks = [line for line in release.splitlines() if "test eax, (" in line]
        self.assertTrue(reserve_state_masks)
        self.assertTrue(release_state_masks)
        self.assertTrue(all("PAGING_SPACE_FLAG_TLB_FLUSH_REQUIRED" not in line for line in reserve_state_masks))
        self.assertTrue(all("PAGING_SPACE_FLAG_TLB_FLUSH_REQUIRED" not in line for line in release_state_masks))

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
        self.assertGreaterEqual(PAGING_SPACE.count("call paging_guard_ledger_range_absent"), 2)
        self.assertIn("EXTERN paging_guard_ledger_range_absent", PAGING_SPACE)
        self.assertNotIn("paging_guard_ledger_range_absent:", PAGING_SPACE)

    def test_test_is_wired_into_memory_group(self) -> None:
        self.assertEqual(MAKEFILE.count("python3 tools/test_paging_guard.py"), 1)
        pycompile_line = next(line for line in MAKEFILE.splitlines() if "python3 -m py_compile" in line)
        self.assertIn("tools/test_paging_guard.py", pycompile_line)


if __name__ == "__main__":
    unittest.main(verbosity=2)
