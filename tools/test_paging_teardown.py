#!/usr/bin/env python3
"""Bounded reference/source-contract tests for retired address-space teardown."""
from __future__ import annotations

from dataclasses import dataclass, field
from pathlib import Path
import unittest

ROOT = Path(__file__).resolve().parents[1]
ASM = (ROOT / "kernel/mm/paging_teardown.asm").read_text()
ABI = (ROOT / "include/paging_teardown.inc").read_text()
UNMAP = (ROOT / "kernel/mm/paging_unmap.asm").read_text()
FINALIZER = (ROOT / "kernel/mm/paging_root_set.asm").read_text()
BUILD = (ROOT / "build.sh").read_text()
MAKE = (ROOT / "Makefile").read_text()
KERNEL = (ROOT / "kernel/entry.asm").read_text()
DOC_PATH = ROOT / "docs/PAGING_TEARDOWN.md"
DOC = DOC_PATH.read_text()

PAGE = 4096
BUDGET_MAX = 256
COMPLETE = 0
IN_PROGRESS = 1
INVALID = 2
STATE_ERROR = 3
LOCKED = 4
UNMAP_ERROR = 5
LEAKED = 6
RESIDUAL = 7
FINALIZE_ERROR = 8
OVERFLOW = 9
METADATA = 10
UNSUPPORTED = 11

READY = 0
RUNNING = 1
BLOCKED = 2
DESTROYED = 3
MAX_U64 = (1 << 64) - 1


@dataclass
class Mapping:
    virtual_base: int
    page_count: int
    owner_id: int = 1
    leaf_size: int = PAGE


@dataclass
class TeardownModel:
    mappings: list[Mapping] = field(default_factory=list)
    root_entries_remaining: int = 0
    active: bool = False
    retiring: bool = True
    interrupts_enabled: bool = False
    lock_available: bool = True
    release_table_success: bool = True
    release_root_success: bool = True
    table_release_failures: int = 0
    pages_unmapped: int = 0
    tables_reclaimed: int = 0
    state: int = READY
    registered: bool = True
    root_released: bool = False
    metadata_released: bool = False
    data_pages_released: int = 0
    generation: int = 1
    unmap_fail_on_page: int | None = None
    finalizer_calls: int = 0

    def step(self, budget: int = 32) -> int:
        if self.state == DESTROYED:
            return COMPLETE
        if budget < 1 or budget > BUDGET_MAX:
            return INVALID
        if self.interrupts_enabled or not self.lock_available:
            return LOCKED
        if self.active or not self.retiring:
            return STATE_ERROR
        if self.table_release_failures:
            self.state = BLOCKED
            return LEAKED
        if self.generation == MAX_U64:
            self.state = BLOCKED
            return OVERFLOW

        self.state = RUNNING
        completed = 0
        while self.mappings and completed < budget:
            row = self.mappings[0]
            if row.owner_id <= 0 or row.page_count <= 0 or row.virtual_base % PAGE:
                self.state = BLOCKED
                return METADATA
            if row.leaf_size != PAGE:
                self.state = BLOCKED
                return UNSUPPORTED
            va = row.virtual_base
            if self.unmap_fail_on_page == va:
                self.state = BLOCKED
                return UNMAP_ERROR
            row.virtual_base += PAGE
            row.page_count -= 1
            if row.page_count == 0:
                self.mappings.pop(0)
            self.pages_unmapped += 1
            self.generation += 1
            completed += 1
            if not self.release_table_success:
                self.table_release_failures = min(self.table_release_failures + 1, 0xFFFFFFFF)
                self.state = BLOCKED
                return LEAKED
            self.tables_reclaimed += 1

        if completed >= budget:
            self.state = RUNNING
            return IN_PROGRESS
        if self.mappings:
            self.state = RUNNING
            return IN_PROGRESS

        self.finalizer_calls += 1
        if self.table_release_failures:
            self.state = BLOCKED
            return LEAKED
        if self.root_entries_remaining:
            self.state = BLOCKED
            return RESIDUAL
        if not self.release_root_success:
            self.state = BLOCKED
            return FINALIZE_ERROR
        self.root_released = True
        self.registered = False
        self.state = DESTROYED
        return COMPLETE


class TeardownReferenceTests(unittest.TestCase):
    def test_small_ledger_is_drained_then_root_finalized(self):
        s = TeardownModel(mappings=[Mapping(0x4000, 3)])
        self.assertEqual(s.step(8), COMPLETE)
        self.assertEqual(s.pages_unmapped, 3)
        self.assertFalse(s.registered)
        self.assertTrue(s.root_released)

    def test_budget_returns_resumable_progress(self):
        s = TeardownModel(mappings=[Mapping(0x4000, 7)])
        self.assertEqual(s.step(3), IN_PROGRESS)
        self.assertEqual(s.pages_unmapped, 3)
        self.assertEqual(s.state, RUNNING)
        self.assertEqual(s.step(3), IN_PROGRESS)
        self.assertEqual(s.step(3), COMPLETE)
        self.assertEqual(s.pages_unmapped, 7)

    def test_exact_budget_boundary_defers_finalization_until_next_step(self):
        s = TeardownModel(mappings=[Mapping(0x4000, 2)])
        self.assertEqual(s.step(2), IN_PROGRESS)
        self.assertEqual(s.finalizer_calls, 0)
        self.assertEqual(s.step(2), COMPLETE)

    def test_multiple_sorted_rows_are_drained_in_order(self):
        s = TeardownModel(mappings=[Mapping(0x4000, 2), Mapping(0x9000, 3)])
        self.assertEqual(s.step(2), IN_PROGRESS)
        self.assertEqual(s.step(3), IN_PROGRESS)
        self.assertEqual(s.step(1), COMPLETE)
        self.assertEqual(s.pages_unmapped, 5)

    def test_empty_ledger_finalizes_empty_root(self):
        s = TeardownModel()
        self.assertEqual(s.step(1), COMPLETE)
        self.assertTrue(s.root_released)
        self.assertEqual(s.finalizer_calls, 1)

    def test_untracked_direct_map_residual_is_not_reported_as_success(self):
        s = TeardownModel(mappings=[Mapping(0x4000, 1)], root_entries_remaining=1)
        self.assertEqual(s.step(4), RESIDUAL)
        self.assertEqual(s.pages_unmapped, 1)
        self.assertTrue(s.registered)
        self.assertFalse(s.root_released)

    def test_huge_leaf_is_rejected_without_guessing(self):
        s = TeardownModel(mappings=[Mapping(0x200000, 512, leaf_size=2 * 1024 * 1024)])
        self.assertEqual(s.step(4), UNSUPPORTED)
        self.assertEqual(s.pages_unmapped, 0)
        self.assertEqual(s.mappings[0].page_count, 512)
        self.assertTrue(s.registered)

    def test_intermediate_table_release_failure_blocks_root_release(self):
        s = TeardownModel(mappings=[Mapping(0x4000, 1)], release_table_success=False)
        self.assertEqual(s.step(1), LEAKED)
        self.assertEqual(s.pages_unmapped, 1)
        self.assertEqual(s.table_release_failures, 1)
        self.assertFalse(s.root_released)
        self.assertTrue(s.registered)

    def test_preexisting_table_release_failure_blocks_all_work(self):
        s = TeardownModel(mappings=[Mapping(0x4000, 1)], table_release_failures=1)
        self.assertEqual(s.step(1), LEAKED)
        self.assertEqual(s.pages_unmapped, 0)

    def test_root_release_failure_keeps_root_registered(self):
        s = TeardownModel(release_root_success=False)
        self.assertEqual(s.step(1), FINALIZE_ERROR)
        self.assertFalse(s.root_released)
        self.assertTrue(s.registered)

    def test_active_root_rejected(self):
        s = TeardownModel(mappings=[Mapping(0x4000, 1)], active=True)
        self.assertEqual(s.step(4), STATE_ERROR)
        self.assertEqual(s.pages_unmapped, 0)

    def test_nonretiring_root_rejected(self):
        s = TeardownModel(retiring=False)
        self.assertEqual(s.step(1), STATE_ERROR)

    def test_interrupts_must_be_disabled(self):
        s = TeardownModel(interrupts_enabled=True, mappings=[Mapping(0x4000, 1)])
        self.assertEqual(s.step(1), LOCKED)
        self.assertEqual(s.pages_unmapped, 0)

    def test_busy_global_lock_does_not_mutate(self):
        s = TeardownModel(lock_available=False, mappings=[Mapping(0x4000, 1)])
        self.assertEqual(s.step(1), LOCKED)
        self.assertEqual(s.pages_unmapped, 0)

    def test_invalid_zero_budget_rejected(self):
        self.assertEqual(TeardownModel().step(0), INVALID)

    def test_budget_above_maximum_rejected(self):
        self.assertEqual(TeardownModel().step(BUDGET_MAX + 1), INVALID)

    def test_empty_mapping_owner_rejected(self):
        s = TeardownModel(mappings=[Mapping(0x4000, 1, owner_id=0)])
        self.assertEqual(s.step(1), METADATA)
        self.assertEqual(s.pages_unmapped, 0)

    def test_zero_page_count_rejected(self):
        s = TeardownModel(mappings=[Mapping(0x4000, 0)])
        self.assertEqual(s.step(1), METADATA)

    def test_unmap_error_retains_registration(self):
        s = TeardownModel(mappings=[Mapping(0x4000, 2)], unmap_fail_on_page=0x4000)
        self.assertEqual(s.step(2), UNMAP_ERROR)
        self.assertEqual(s.pages_unmapped, 0)
        self.assertTrue(s.registered)

    def test_mapped_data_pages_are_never_released(self):
        s = TeardownModel(mappings=[Mapping(0x4000, 4)])
        self.assertEqual(s.step(4), IN_PROGRESS)
        self.assertEqual(s.step(1), COMPLETE)
        self.assertEqual(s.data_pages_released, 0)

    def test_caller_metadata_is_not_released_by_orchestrator(self):
        s = TeardownModel()
        self.assertEqual(s.step(1), COMPLETE)
        self.assertFalse(s.metadata_released)

    def test_completed_context_is_idempotent(self):
        s = TeardownModel()
        self.assertEqual(s.step(1), COMPLETE)
        finalizer_calls = s.finalizer_calls
        self.assertEqual(s.step(1), COMPLETE)
        self.assertEqual(s.finalizer_calls, finalizer_calls)

    def test_generation_exhaustion_blocks_before_unmap(self):
        s = TeardownModel(mappings=[Mapping(0x4000, 1)], generation=MAX_U64)
        self.assertEqual(s.step(1), OVERFLOW)
        self.assertEqual(s.pages_unmapped, 0)

    def test_near_saturated_release_failure_counter_blocks_without_mutation(self):
        s = TeardownModel(mappings=[Mapping(0x4000, 1)], release_table_success=False,
                          table_release_failures=0xFFFFFFFE)
        self.assertEqual(s.step(1), LEAKED)
        self.assertEqual(s.table_release_failures, 0xFFFFFFFE)
        self.assertEqual(s.pages_unmapped, 0)
        self.assertFalse(s.root_released)

    def test_finalizer_is_not_called_while_mappings_remain(self):
        s = TeardownModel(mappings=[Mapping(0x4000, 2)])
        self.assertEqual(s.step(1), IN_PROGRESS)
        self.assertEqual(s.finalizer_calls, 0)


class TeardownSourceContractTests(unittest.TestCase):
    def test_export_and_dependencies_are_present(self):
        for token in ("GLOBAL paging_space_teardown_step", "EXTERN paging_space_unmap_page",
                      "EXTERN paging_root_set_finalize_retired"):
            self.assertIn(token, ASM)

    def test_bounded_budget_and_progress_states_are_declared(self):
        self.assertIn("PAGING_SPACE_TEARDOWN_MAX_PAGES_PER_STEP 256", ABI)
        self.assertIn("PAGING_TEARDOWN_STATE_IN_PROGRESS", ABI)
        self.assertIn("PAGING_TEARDOWN_STATE_BLOCKED", ABI)

    def test_build_manifest_links_teardown_object_into_both_kernels(self):
        self.assertIn("kernel/mm/paging_teardown.asm", BUILD)
        self.assertEqual(BUILD.count('"$BUILD/obj/kernel-paging-teardown.o"'), 3)

    def test_makefile_runs_suite_once_and_compiles_it(self):
        self.assertIn("tools/test_paging_teardown.py", MAKE)
        self.assertEqual(MAKE.count("python3 tools/test_paging_teardown.py"), 1)

    def test_documentation_exists_and_records_residual_limit(self):
        self.assertTrue(DOC_PATH.is_file())
        body = DOC
        self.assertIn("RESIDUAL", body)
        self.assertIn("direct-map", body)
        self.assertIn("4-KiB", body)

    def test_existing_unmap_and_root_finalizer_remain_the_authorities(self):
        self.assertIn("call paging_space_unmap_page", ASM)
        self.assertIn("call paging_root_set_finalize_retired", ASM)
        self.assertIn("GLOBAL paging_space_unmap_page", UNMAP)
        self.assertIn("GLOBAL paging_root_set_finalize_retired", FINALIZER)

    def test_finalizer_only_runs_after_empty_ledger(self):
        empty = ASM.index(".ledger_empty:")
        finalize = ASM.index("call paging_root_set_finalize_retired")
        self.assertGreater(finalize, empty)
        before = ASM[:finalize]
        self.assertIn("cmp dword [r13 + PAGING_SPACE_INFO.mapping_count], 0", before)

    def test_release_failure_prevents_finalization(self):
        self.assertIn("PAGING_SPACE_INFO.table_page_release_failures", ASM)
        self.assertIn("PAGING_TEARDOWN_STATUS_LEAKED", ASM)

    def test_huge_or_untracked_leaves_are_not_claimed_as_complete(self):
        self.assertIn("PAGING_TEARDOWN_STATUS_RESIDUAL", ASM)
        self.assertIn("PAGING_TEARDOWN_STATUS_UNSUPPORTED", ASM)
        self.assertIn("root stays registered and allocated", ASM)

    def test_root_descriptor_array_cannot_overlap_unmap_context(self):
        self.assertIn(
            "TD_DISJOINT [rsp + TD_LOCAL_ROOTS], [rsp + TD_LOCAL_ROOT_BYTES], r15, PAGING_SPACE_UNMAP_CONTEXT_size",
            ASM,
        )

    def test_root_inventory_is_revalidated_between_unmap_steps(self):
        snapshot = ASM.split(".snapshot_next:", 1)[1].split(".snapshot_ready:", 1)[0]
        self.assertIn("call paging_root_set_validate_locked", snapshot)

    def test_table_release_failure_sets_a_specific_detail(self):
        leak = ASM.split(".leaked_error_nolock:", 1)[1].split(".finalize_error:", 1)[0]
        self.assertIn("PAGING_SPACE_ERROR_UNMAP_TABLE", leak)

    def test_mapping_lookup_errors_are_not_misclassified_as_unsupported(self):
        unmap_error = ASM.split(".unmap_error:", 1)[1].split(".unmap_unsupported:", 1)[0]
        self.assertNotIn("PAGING_SPACE_ERROR_MAPPING", unmap_error)
        self.assertIn("PAGING_SPACE_ERROR_UNMAP_POLICY", unmap_error)

    def test_orchestrator_is_not_called_from_startup(self):
        self.assertNotIn("call paging_space_teardown_step", KERNEL)

    def test_data_and_caller_metadata_are_not_released(self):
        self.assertNotIn("page_allocator_release", ASM)
        self.assertIn("never releases mapped data pages", ABI)


if __name__ == "__main__":
    unittest.main(verbosity=2)
