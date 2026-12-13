#!/usr/bin/env python3
"""Reference and source-contract tests for exclusive physical-MMIO claims."""
from __future__ import annotations

from dataclasses import dataclass
from pathlib import Path
import unittest

ROOT = Path(__file__).resolve().parents[1]
ASM = (ROOT / "kernel/mm/mmio_registry.asm").read_text(encoding="utf-8")
ABI = (ROOT / "include/mmio_registry.inc").read_text(encoding="utf-8")
BUILD = (ROOT / "build.sh").read_text(encoding="utf-8")
MAKEFILE = (ROOT / "Makefile").read_text(encoding="utf-8")

U64_MAX = (1 << 64) - 1
PAGE = 0x1000
MAX_ENTRIES = 64
OK, INVALID, CONFLICT, CAPACITY, CORRUPT, GENERATION, STALE = range(7)
KIND_ECAM, KIND_FRAMEBUFFER, KIND_LAPIC, KIND_IOAPIC, KIND_HPET, KIND_OTHER = range(1, 7)


@dataclass(frozen=True)
class Handle:
    slot: int
    generation: int
    owner: int


@dataclass
class Entry:
    base: int = 0
    length: int = 0
    owner: int = 0
    generation: int = 0
    kind: int = 0
    active: bool = False
    reserved: int = 0


class Registry:
    """Small executable model of the assembly registry's state machine."""

    def __init__(self, capacity: int = 8, next_generation: int = 1):
        if not isinstance(capacity, int) or not 1 <= capacity <= MAX_ENTRIES:
            raise ValueError("invalid capacity")
        self.capacity = capacity
        self.entries = [Entry() for _ in range(capacity)]
        self.active_count = 0
        self.next_generation = next_generation

    @staticmethod
    def _valid_interval(base: int, length: int) -> tuple[int, int] | None:
        if not isinstance(base, int) or not isinstance(length, int):
            return None
        if base <= 0 or base > U64_MAX or length <= 0 or length > U64_MAX:
            return None
        if base % PAGE or length % PAGE:
            return None
        end = base + length
        if end > U64_MAX:
            return None
        return base, end

    def validate(self) -> bool:
        if not 1 <= self.capacity <= MAX_ENTRIES or len(self.entries) != self.capacity:
            return False
        if not isinstance(self.active_count, int) or not 0 <= self.active_count <= self.capacity:
            return False
        if not isinstance(self.next_generation, int) or not 1 <= self.next_generation <= U64_MAX:
            return False
        active: list[tuple[int, int, int]] = []
        generations: set[int] = set()
        for entry in self.entries:
            if not entry.active:
                if any((entry.base, entry.length, entry.owner, entry.generation,
                        entry.kind, entry.reserved)):
                    return False
                continue
            interval = self._valid_interval(entry.base, entry.length)
            if interval is None or not entry.owner or not entry.generation:
                return False
            if entry.generation >= self.next_generation or entry.generation in generations:
                return False
            if not KIND_ECAM <= entry.kind <= KIND_OTHER or entry.reserved:
                return False
            for start, end, _generation in active:
                if interval[0] < end and interval[1] > start:
                    return False
            active.append((interval[0], interval[1], entry.generation))
            generations.add(entry.generation)
        return len(active) == self.active_count

    def claim(self, base: int, length: int, owner: int, kind: int) -> tuple[int, Handle | None]:
        interval = self._valid_interval(base, length)
        if interval is None or not isinstance(owner, int) or owner <= 0 or owner > U64_MAX:
            return INVALID, None
        if not isinstance(kind, int) or not KIND_ECAM <= kind <= KIND_OTHER:
            return INVALID, None
        if not self.validate():
            return CORRUPT, None
        free = None
        for index, entry in enumerate(self.entries):
            if not entry.active:
                if free is None:
                    free = index
                continue
            other = (entry.base, entry.base + entry.length)
            if interval[0] < other[1] and interval[1] > other[0]:
                return CONFLICT, None
        if free is None:
            return CAPACITY, None
        if self.next_generation in (0, U64_MAX):
            return GENERATION, None
        generation = self.next_generation
        self.next_generation += 1
        self.entries[free] = Entry(base, length, owner, generation, kind, True, 0)
        self.active_count += 1
        return OK, Handle(free, generation, owner)

    def release(self, handle: Handle) -> int:
        if not self.validate():
            return CORRUPT
        if not isinstance(handle, Handle) or not 0 <= handle.slot < self.capacity:
            return STALE
        entry = self.entries[handle.slot]
        if (not entry.active or handle.generation != entry.generation
                or handle.owner != entry.owner or handle.generation == 0 or handle.owner == 0):
            return STALE
        self.entries[handle.slot] = Entry()
        self.active_count -= 1
        return OK


class MmioRegistryReferenceTests(unittest.TestCase):
    def test_initialize_empty_registry(self) -> None:
        registry = Registry()
        self.assertTrue(registry.validate())
        self.assertEqual(registry.active_count, 0)

    def test_claim_and_validate(self) -> None:
        registry = Registry()
        status, handle = registry.claim(0xE0000000, 0x100000, 1, KIND_ECAM)
        self.assertEqual(status, OK)
        self.assertIsNotNone(handle)
        self.assertEqual(registry.active_count, 1)
        self.assertTrue(registry.validate())

    def test_overlapping_claim_is_rejected_even_for_same_owner(self) -> None:
        registry = Registry()
        self.assertEqual(registry.claim(0xE0000000, 0x2000, 9, KIND_ECAM)[0], OK)
        self.assertEqual(registry.claim(0xE0001000, 0x1000, 9, KIND_ECAM)[0], CONFLICT)

    def test_overlapping_claim_is_rejected_for_different_owner(self) -> None:
        registry = Registry()
        self.assertEqual(registry.claim(0xE0000000, 0x2000, 9, KIND_ECAM)[0], OK)
        self.assertEqual(registry.claim(0xE0001000, 0x1000, 10, KIND_HPET)[0], CONFLICT)

    def test_adjacent_half_open_ranges_are_allowed(self) -> None:
        registry = Registry()
        self.assertEqual(registry.claim(0xE0000000, PAGE, 1, KIND_ECAM)[0], OK)
        self.assertEqual(registry.claim(0xE0001000, PAGE, 2, KIND_IOAPIC)[0], OK)
        self.assertTrue(registry.validate())

    def test_release_clears_slot_and_handle_becomes_stale(self) -> None:
        registry = Registry()
        status, handle = registry.claim(0xE0000000, PAGE, 1, KIND_ECAM)
        self.assertEqual(status, OK)
        assert handle is not None
        self.assertEqual(registry.release(handle), OK)
        self.assertEqual(registry.active_count, 0)
        self.assertEqual(registry.release(handle), STALE)

    def test_reused_slot_uses_new_generation(self) -> None:
        registry = Registry(capacity=1)
        status, old = registry.claim(0xE0000000, PAGE, 1, KIND_ECAM)
        self.assertEqual(status, OK)
        assert old is not None
        self.assertEqual(registry.release(old), OK)
        status, new = registry.claim(0xE0002000, PAGE, 1, KIND_ECAM)
        self.assertEqual(status, OK)
        assert new is not None
        self.assertEqual(new.slot, old.slot)
        self.assertNotEqual(new.generation, old.generation)
        self.assertEqual(registry.release(old), STALE)

    def test_forged_owner_or_generation_is_stale(self) -> None:
        registry = Registry()
        status, handle = registry.claim(0xE0000000, PAGE, 1, KIND_ECAM)
        self.assertEqual(status, OK)
        assert handle is not None
        self.assertEqual(registry.release(Handle(handle.slot, handle.generation, 2)), STALE)
        self.assertEqual(registry.release(Handle(handle.slot, handle.generation + 1, 1)), STALE)
        self.assertTrue(registry.validate())

    def test_capacity_exhaustion_is_reported(self) -> None:
        registry = Registry(capacity=1)
        self.assertEqual(registry.claim(0xE0000000, PAGE, 1, KIND_ECAM)[0], OK)
        self.assertEqual(registry.claim(0xE0002000, PAGE, 2, KIND_ECAM)[0], CAPACITY)

    def test_unaligned_zero_and_wrapping_ranges_are_rejected(self) -> None:
        registry = Registry()
        for base, length in ((0xE0000001, PAGE), (0xE0000000, 0),
                             (0xE0000000, PAGE + 1), (U64_MAX - PAGE + 1, PAGE)):
            with self.subTest(base=base, length=length):
                self.assertEqual(registry.claim(base, length, 1, KIND_ECAM)[0], INVALID)

    def test_invalid_owner_and_kind_are_rejected(self) -> None:
        registry = Registry()
        self.assertEqual(registry.claim(0xE0000000, PAGE, 0, KIND_ECAM)[0], INVALID)
        self.assertEqual(registry.claim(0xE0000000, PAGE, 1, 0)[0], INVALID)
        self.assertEqual(registry.claim(0xE0000000, PAGE, 1, KIND_OTHER + 1)[0], INVALID)

    def test_corrupt_active_count_fails_closed(self) -> None:
        registry = Registry()
        registry.entries[0] = Entry(0xE0000000, PAGE, 1, 1, KIND_ECAM, True, 0)
        registry.next_generation = 2
        self.assertFalse(registry.validate())
        self.assertEqual(registry.claim(0xE0002000, PAGE, 2, KIND_ECAM)[0], CORRUPT)

    def test_overlapping_corrupt_ledger_fails_closed(self) -> None:
        registry = Registry()
        registry.entries[0] = Entry(0xE0000000, 0x2000, 1, 1, KIND_ECAM, True, 0)
        registry.entries[1] = Entry(0xE0001000, PAGE, 2, 2, KIND_HPET, True, 0)
        registry.active_count = 2
        registry.next_generation = 3
        self.assertFalse(registry.validate())

    def test_duplicate_generation_fails_closed(self) -> None:
        registry = Registry()
        registry.entries[0] = Entry(0xE0000000, PAGE, 1, 1, KIND_ECAM, True, 0)
        registry.entries[1] = Entry(0xE0002000, PAGE, 2, 1, KIND_HPET, True, 0)
        registry.active_count = 2
        registry.next_generation = 2
        self.assertFalse(registry.validate())

    def test_generation_wrap_is_refused(self) -> None:
        registry = Registry(next_generation=U64_MAX)
        self.assertEqual(registry.claim(0xE0000000, PAGE, 1, KIND_ECAM)[0], GENERATION)
        self.assertEqual(registry.next_generation, U64_MAX)

    def test_empty_slot_must_be_fully_zeroed(self) -> None:
        registry = Registry()
        registry.entries[0].owner = 7
        self.assertFalse(registry.validate())


class MmioRegistrySourceContractTests(unittest.TestCase):
    def test_public_abi_and_records_are_declared(self) -> None:
        for symbol in ("mmio_registry_init", "mmio_registry_claim",
                       "mmio_registry_release", "mmio_registry_validate"):
            self.assertIn(f"GLOBAL {symbol}", ASM)
        self.assertIn("struc MMIO_REGISTRY_INFO", ABI)
        self.assertIn("struc MMIO_REGISTRY_ENTRY", ABI)
        self.assertIn("struc MMIO_REGISTRY_HANDLE", ABI)
        self.assertIn("MMIO_REGISTRY_MAX_ENTRIES       64", ABI)

    def test_claim_and_release_use_atomic_lock_and_bounded_scan(self) -> None:
        self.assertIn("lock cmpxchg dword [r12 + MMIO_REGISTRY_INFO.lock], edx", ASM)
        self.assertIn("pause", ASM)
        self.assertIn("call mmio_registry_validate_locked", ASM)
        self.assertIn("MMIO_REGISTRY_STATUS_CONFLICT", ASM)
        self.assertIn("MMIO_REGISTRY_STATUS_STALE", ASM)

    def test_generation_and_alias_invariants_are_enforced(self) -> None:
        self.assertIn("MMIO_REGISTRY_INFO.next_generation", ASM)
        self.assertIn("MMIO_REGISTRY_ENTRY.generation", ASM)
        self.assertIn("generations are unique within a registry", ASM)
        self.assertIn("inc dword [r12 + MMIO_REGISTRY_INFO.active_count]", ASM)

    def test_lapic_claim_runs_inside_exact_alias_guard_transaction(self) -> None:
        lower = ASM.lower()
        self.assertNotRegex(lower, r"(?m)^\s*(?:wrmsr|mov\s+cr[0-4]|in\s+[a-z]|out\s+[a-z])\b")
        kernel_entry = (ROOT / "kernel/entry.asm").read_text(encoding="utf-8")
        self.assertIn("call paging_root_set_init_active", kernel_entry)
        self.assertIn("call paging_alias_guard_callback", kernel_entry)
        self.assertLess(kernel_entry.index("call paging_alias_guard_callback"), kernel_entry.index("call mmio_registry_init"))
        begin = kernel_entry.index("mov edi, 1", kernel_entry.index("call mmio_registry_init"))
        claim = kernel_entry.index("call mmio_registry_claim")
        end = kernel_entry.index("mov edi, 2", claim)
        self.assertLess(kernel_entry.index("call mmio_registry_init"), begin)
        self.assertLess(begin, claim)
        self.assertLess(claim, end)
        self.assertIn("MMIO_RESOURCE_KIND_LAPIC", kernel_entry)
        self.assertIn("lapic_mmio_handle", kernel_entry)
        self.assertIn("lapic_claim_transaction_fatal", kernel_entry)
        self.assertLess(claim, kernel_entry.index("call mmio_registry_authorize_mapping"))
        self.assertLess(kernel_entry.index("call mmio_registry_authorize_mapping"), kernel_entry.index("call cache_policy_range_is_uc"))
        self.assertLess(kernel_entry.index("call cache_policy_range_is_uc"), end)
        self.assertNotIn("call pcie_ecam_authorize_resource", kernel_entry)

    def test_lapic_mapping_authorization_fails_closed_without_installing_a_pte(self) -> None:
        kernel_entry = (ROOT / "kernel/entry.asm").read_text(encoding="utf-8")
        ownership_gate = kernel_entry.index("cmp dword [rel lapic_ownership_status], 1")
        begin_call = kernel_entry.index("call paging_alias_guard_callback", ownership_gate)
        begin_failure = kernel_entry.index("jne .lapic_claim_unavailable", begin_call)
        claim_call = kernel_entry.index("call mmio_registry_claim", begin_call)
        self.assertLess(ownership_gate, begin_call)
        self.assertLess(begin_call, begin_failure)
        self.assertLess(begin_failure, claim_call)

        claim_gate = kernel_entry.index("cmp dword [rel lapic_registry_claim_status], MMIO_REGISTRY_STATUS_OK")
        auth_call = kernel_entry.index("call mmio_registry_authorize_mapping")
        uc_call = kernel_entry.index("call cache_policy_range_is_uc")
        policy_publish = kernel_entry.index("mov dword [rel lapic_mapping_policy_status], 1")
        guard_end = kernel_entry.index("mov edi, 2", claim_call)
        self.assertLess(claim_gate, auth_call)
        self.assertLess(auth_call, uc_call)
        self.assertLess(uc_call, policy_publish)
        self.assertLess(policy_publish, guard_end)
        self.assertIn("jne .lapic_mapping_policy_done", kernel_entry[claim_gate:auth_call])
        self.assertIn("test eax, eax", kernel_entry[auth_call:uc_call])
        self.assertIn("test eax, eax", kernel_entry[uc_call:policy_publish])

        # Authorization is intentionally not a mapping operation. Startup must
        # not write a page-table entry or call a page-table commit backend here.
        startup = kernel_entry[ownership_gate:kernel_entry.index(".paging_root_set_done:", ownership_gate)]
        for forbidden in ("call paging_commit_map_full", "call paging_commit_map_4k_full",
                          "call paging_commit_map_4k", "invlpg", "mov cr3"):
            self.assertNotIn(forbidden, startup)
        self.assertIn("no page-table entry installed", kernel_entry)

    def test_module_is_linked_into_both_kernel_outputs(self) -> None:
        self.assertEqual(BUILD.count('"$ROOT/kernel/mm/mmio_registry.asm"'), 1)
        self.assertEqual(BUILD.count('"$BUILD/obj/kernel-mmio-registry.o"'), 3)

    def test_test_suite_is_integrated_into_bounded_validation(self) -> None:
        self.assertIn("tools/test_mmio_registry.py", MAKEFILE)
        self.assertIn("check-firmware:", MAKEFILE)


if __name__ == "__main__":
    unittest.main(verbosity=2)
