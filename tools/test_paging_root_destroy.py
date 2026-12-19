#!/usr/bin/env python3
"""Reference/source-contract tests for retired address-space finalization."""
from __future__ import annotations

from dataclasses import dataclass, field
from pathlib import Path
import unittest

ROOT = Path(__file__).resolve().parents[1]
ROOT_SET_ABI = (ROOT / "include/paging_root_set.inc").read_text()
PAGING_ABI = (ROOT / "include/paging.inc").read_text()
SPACE_FINALIZER_RUST = (ROOT / "kernel/rust/src/mm/root_set_finalize.rs").read_text(encoding="utf-8")
SPACE_RECORDS_RUST = (ROOT / "kernel/rust/src/mm/records.rs").read_text(encoding="utf-8")
ENTRY = (ROOT / "kernel/entry.asm").read_text()
MAKEFILE = (ROOT / "Makefile").read_text()

OK = 0
INVALID = 1
STATE = 2
LOCKED = 3
NOT_FOUND = 6
ACTIVE = 7
GENERATION = 8
OWNER = 9
NOT_EMPTY = 12
LEAKED = 13
RECLAIM = 14
METADATA = 15

ROOT_VALID_INACTIVE_RETIRING = (1 << 0) | (1 << 2) | (1 << 4)
SPACE_VALID_TLB_RETIRING = (1 << 0) | (1 << 3) | (1 << 4)
SPACE_DESTROYED = 1 << 5
MAX_U64 = (1 << 64) - 1
PAGE = 4096


@dataclass
class RetiredSpace:
    root_pa: int = 0x500000
    root_flags: int = ROOT_VALID_INACTIVE_RETIRING
    space_flags: int = SPACE_VALID_TLB_RETIRING
    mapping_count: int = 0
    table_page_release_failures: int = 0
    root_entries: list[int] = field(default_factory=lambda: [0] * 512)
    owner_valid: bool = True
    resolver_valid: bool = True
    release_success: bool = True
    generation: int = 4
    root_set_generation: int = 9
    active_root_pa: int = 0x100000
    released: bool = False
    registered: bool = True
    metadata_cleared: bool = False

    def finalize(self, *, if_disabled: bool = True, lock_available: bool = True) -> int:
        if not if_disabled or not lock_available:
            return LOCKED
        if self.root_pa % PAGE or self.root_pa == 0:
            return INVALID
        if self.root_flags != ROOT_VALID_INACTIVE_RETIRING:
            return STATE
        if self.space_flags != SPACE_VALID_TLB_RETIRING:
            return STATE
        if self.root_pa == self.active_root_pa:
            return ACTIVE
        if self.mapping_count:
            return NOT_EMPTY
        if self.table_page_release_failures:
            return LEAKED
        if self.generation == MAX_U64 or self.root_set_generation == MAX_U64:
            return GENERATION
        if not self.owner_valid:
            return OWNER
        if not self.resolver_valid:
            return METADATA
        if len(self.root_entries) != 512 or any(self.root_entries):
            return NOT_EMPTY
        if not self.release_success:
            return RECLAIM
        # Root release succeeds while its descriptor is still registered and
        # the global lock is held. Descriptor removal then becomes infallible.
        self.released = True
        self.registered = False
        self.root_set_generation += 1
        self.space_flags = SPACE_DESTROYED
        self.generation += 1
        self.mapping_count = 0
        self.metadata_cleared = True
        return OK


class RetiredRootFinalizationTests(unittest.TestCase):
    def test_success_releases_root_then_removes_inventory_entry(self):
        s = RetiredSpace()
        self.assertEqual(s.finalize(), OK)
        self.assertTrue(s.released)
        self.assertFalse(s.registered)
        self.assertEqual(s.space_flags, SPACE_DESTROYED)
        self.assertTrue(s.metadata_cleared)

    def test_if_enabled_rejected_without_mutation(self):
        s = RetiredSpace()
        before = s.__dict__.copy()
        self.assertEqual(s.finalize(if_disabled=False), LOCKED)
        self.assertEqual(s.__dict__, before)

    def test_shared_lock_busy_rejected(self):
        self.assertEqual(RetiredSpace().finalize(lock_available=False), LOCKED)

    def test_active_root_never_finalized(self):
        s = RetiredSpace(active_root_pa=0x500000)
        self.assertEqual(s.finalize(), ACTIVE)
        self.assertTrue(s.registered)
        self.assertFalse(s.released)

    def test_not_retiring_descriptor_rejected(self):
        s = RetiredSpace(root_flags=1 | 4)
        self.assertEqual(s.finalize(), STATE)

    def test_not_retiring_space_rejected(self):
        s = RetiredSpace(space_flags=1 | 8)
        self.assertEqual(s.finalize(), STATE)

    def test_ever_activated_or_sealed_space_rejected(self):
        s = RetiredSpace(space_flags=SPACE_VALID_TLB_RETIRING | (1 << 1))
        self.assertEqual(s.finalize(), STATE)

    def test_nonempty_mapping_ledger_rejected(self):
        self.assertEqual(RetiredSpace(mapping_count=1).finalize(), NOT_EMPTY)

    def test_known_detached_table_release_failure_blocks_root_release(self):
        s = RetiredSpace(table_page_release_failures=1)
        self.assertEqual(s.finalize(), LEAKED)
        self.assertTrue(s.registered)
        self.assertFalse(s.released)

    def test_saturated_release_failure_counter_blocks_finalization(self):
        self.assertEqual(RetiredSpace(table_page_release_failures=0xFFFFFFFF).finalize(), LEAKED)

    def test_nonempty_root_table_rejected(self):
        entries = [0] * 512
        entries[17] = 0x900003
        self.assertEqual(RetiredSpace(root_entries=entries).finalize(), NOT_EMPTY)

    def test_stale_nonpresent_root_entry_rejected(self):
        entries = [0] * 512
        entries[3] = 0x900002  # non-present but nonzero is not a clean root
        self.assertEqual(RetiredSpace(root_entries=entries).finalize(), NOT_EMPTY)

    def test_wrong_root_entry_count_rejected(self):
        self.assertEqual(RetiredSpace(root_entries=[0] * 511).finalize(), NOT_EMPTY)

    def test_owner_failure_keeps_descriptor(self):
        s = RetiredSpace(owner_valid=False)
        self.assertEqual(s.finalize(), OWNER)
        self.assertTrue(s.registered)

    def test_resolver_failure_keeps_descriptor(self):
        s = RetiredSpace(resolver_valid=False)
        self.assertEqual(s.finalize(), METADATA)
        self.assertTrue(s.registered)

    def test_allocator_release_failure_keeps_descriptor_and_root_owned(self):
        s = RetiredSpace(release_success=False)
        self.assertEqual(s.finalize(), RECLAIM)
        self.assertTrue(s.registered)
        self.assertFalse(s.released)

    def test_root_set_generation_wrap_rejected(self):
        self.assertEqual(RetiredSpace(root_set_generation=MAX_U64).finalize(), GENERATION)

    def test_space_generation_wrap_rejected(self):
        self.assertEqual(RetiredSpace(generation=MAX_U64).finalize(), GENERATION)

    def test_unaligned_root_rejected(self):
        self.assertEqual(RetiredSpace(root_pa=0x500001).finalize(), INVALID)

    def test_zero_root_rejected(self):
        self.assertEqual(RetiredSpace(root_pa=0).finalize(), INVALID)

    def test_repeated_finalization_rejected_after_success(self):
        s = RetiredSpace()
        self.assertEqual(s.finalize(), OK)
        self.assertEqual(s.finalize(), STATE)

    def test_finalizer_uses_explicit_destroyed_flag_and_release_failure_counter(self):
        self.assertIn("const SPACE_FLAG_DESTROYED: u32 = 1 << 5", SPACE_FINALIZER_RUST)
        self.assertIn("(*space).flags = SPACE_FLAG_DESTROYED", SPACE_FINALIZER_RUST)
        self.assertIn("table_page_release_failures", SPACE_RECORDS_RUST)
        self.assertIn("s.table_page_release_failures != 0", SPACE_FINALIZER_RUST)

    def test_finalizer_is_not_called_from_startup(self):
        self.assertNotIn("call paging_root_set_finalize_retired", ENTRY)

    def test_finalize_context_abi_size(self):
        self.assertIn("PAGING_ROOT_SET_FINALIZE_CONTEXT_size != 56", ROOT_SET_ABI)

    def test_release_callback_contract_is_explicit(self):
        self.assertIn("release_root_page", ROOT_SET_ABI)
        self.assertIn("PAGE_OWNER_PAGE_TABLE", ROOT_SET_ABI)
        self.assertIn("callback failure", ROOT_SET_ABI.lower())

    def test_release_failure_counter_keeps_same_info_abi_size(self):
        self.assertIn("PAGING_SPACE_INFO_size != 64", PAGING_ABI)
        self.assertIn("table_page_release_failures", PAGING_ABI)

    def test_test_is_in_memory_group_and_pycompile(self):
        self.assertIn("tools/test_paging_root_destroy.py", MAKEFILE)
        pycompile = MAKEFILE.split("py_compile", 1)[1].split("\n", 1)[0]
        self.assertIn("tools/test_paging_root_destroy.py", pycompile)


if __name__ == "__main__":
    unittest.main(verbosity=2)
