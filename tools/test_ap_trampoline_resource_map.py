#!/usr/bin/env python3
"""Reference transaction tests for AP resource mapping publication."""
from __future__ import annotations

from dataclasses import dataclass
from enum import Enum, auto
import unittest
from pathlib import Path


class State(Enum):
    ALLOCATED = auto()
    MAPPING_STACK = auto()
    MAPPING_LOCAL = auto()
    MAPPINGS_COMMITTED = auto()
    LEDGER_PARTIAL = auto()
    COMMITTED_UNLEDGERED = auto()
    LEDGERED = auto()
    ROLLBACK_REQUIRED = auto()
    MAPPING_RECOVERY_REQUIRED = auto()


class MapResult(Enum):
    COMMITTED = auto()
    EXACT_UNCHANGED = auto()
    FAILED = auto()
    COMMITTED_UNLEDGERED = auto()


@dataclass
class Record:
    state: State = State.ALLOCATED
    stack_mapped: bool = False
    local_mapped: bool = False
    stack_owned_by_transaction: bool = False
    local_owned_by_transaction: bool = False
    ledgered_extents: int = 0
    error: str = ""


def publish(record: Record, map_stack, map_local, unmap_stack, ledger_stack, ledger_local):
    """Model the required ordering; callbacks represent independently verified APIs."""
    if record.state is not State.ALLOCATED:
        return "bad-state"
    record.state = State.MAPPING_STACK
    result = map_stack()
    if result is MapResult.FAILED:
        record.state, record.error = State.ALLOCATED, "stack-map"
        return "map-failed"
    record.stack_mapped = result in (MapResult.COMMITTED, MapResult.EXACT_UNCHANGED,
                                     MapResult.COMMITTED_UNLEDGERED)
    record.stack_owned_by_transaction = result is MapResult.COMMITTED
    if result is MapResult.COMMITTED_UNLEDGERED:
        record.state, record.error = State.MAPPING_RECOVERY_REQUIRED, "stack-map-postcommit"
        return "mapping-recovery-required"

    record.state = State.MAPPING_LOCAL
    result = map_local()
    if result is MapResult.FAILED:
        if record.stack_owned_by_transaction:
            if not unmap_stack():
                record.state, record.error = State.ROLLBACK_REQUIRED, "stack-unmap"
                return "rollback-required"
            record.stack_mapped = False
            record.stack_owned_by_transaction = False
        record.state, record.error = State.ALLOCATED, "local-map"
        return "map-failed"
    record.local_mapped = result in (MapResult.COMMITTED, MapResult.EXACT_UNCHANGED,
                                     MapResult.COMMITTED_UNLEDGERED)
    record.local_owned_by_transaction = result is MapResult.COMMITTED
    if result is MapResult.COMMITTED_UNLEDGERED:
        record.state, record.error = State.MAPPING_RECOVERY_REQUIRED, "local-map-postcommit"
        return "mapping-recovery-required"
    record.state = State.MAPPINGS_COMMITTED

    if not ledger_stack():
        record.state, record.error = State.COMMITTED_UNLEDGERED, "ledger-stack"
        return "committed-unledgered"
    record.ledgered_extents = 1
    if not ledger_local():
        record.state, record.error = State.LEDGER_PARTIAL, "ledger-local"
        return "ledger-partial"
    record.ledgered_extents = 2
    record.state = State.LEDGERED
    record.error = ""
    return "ready-for-initialization"


def recover_mapping(record: Record, verify_stack, map_local, verify_local,
                    ledger_stack, ledger_local):
    """Reconcile uncertain post-commit mapping outcomes before ledgering.

    Unlike ledger recovery, this path must revalidate the page-table state. It
    never assumes a mapping is complete merely because a commit callback
    reported that a store occurred.
    """
    if record.state is not State.MAPPING_RECOVERY_REQUIRED:
        return "bad-state"
    if not record.stack_mapped or not verify_stack():
        record.error = "verify-stack-mapping"
        return "mapping-recovery-required"
    if not record.local_mapped:
        result = map_local()
        if result is MapResult.FAILED:
            record.error = "local-map"
            return "mapping-recovery-required"
        record.local_mapped = True
        record.local_owned_by_transaction = result in (
            MapResult.COMMITTED, MapResult.COMMITTED_UNLEDGERED)
    if not verify_local():
        record.error = "verify-local-mapping"
        return "mapping-recovery-required"
    record.state = State.MAPPINGS_COMMITTED
    record.error = ""
    if not ledger_stack():
        record.state, record.error = State.COMMITTED_UNLEDGERED, "ledger-stack"
        return "committed-unledgered"
    record.ledgered_extents = 1
    if not ledger_local():
        record.state, record.error = State.LEDGER_PARTIAL, "ledger-local"
        return "ledger-partial"
    record.ledgered_extents = 2
    record.state = State.LEDGERED
    record.error = ""
    return "ready-for-initialization"


def recover_ledger(record: Record, ledger_stack, ledger_local):
    """Retry ledger publication only; never remap or unmap committed pages."""
    if record.state not in (State.COMMITTED_UNLEDGERED, State.LEDGER_PARTIAL):
        return "bad-state"
    if not record.stack_mapped or not record.local_mapped:
        return "inconsistent-record"
    if record.ledgered_extents == 0:
        if not ledger_stack():
            record.error = "ledger-stack"
            return "recovery-required"
        record.ledgered_extents = 1
    if record.ledgered_extents == 1:
        if not ledger_local():
            record.state, record.error = State.LEDGER_PARTIAL, "ledger-local"
            return "recovery-required"
        record.ledgered_extents = 2
    record.state, record.error = State.LEDGERED, ""
    return "ready-for-initialization"


def initialize(record: Record, resolve_writable_wb, zero_extent):
    """Initialize only after both mappings are ledgered and aliases are proven."""
    if record.state is not State.LEDGERED or record.ledgered_extents != 2:
        return "bad-state"
    aliases = resolve_writable_wb()
    if aliases is None or len(aliases) != 2 or not all(aliases):
        record.error = "writable-wb-alias"
        return "alias-rejected"
    if not zero_extent(aliases[0], aliases[1]):
        record.error = "initialization-failed"
        return "initialization-failed"
    record.error = ""
    return "initialized"


@dataclass
class ExtentProgress:
    mapped_pages: int = 0
    transaction_pages: list[int] | None = None
    existing_pages: list[int] | None = None
    uncertain_page: int | None = None
    error: str = ""

    def __post_init__(self):
        if self.transaction_pages is None:
            self.transaction_pages = []
        if self.existing_pages is None:
            self.existing_pages = []


def map_extent_pages(page_count, commit_page, unmap_page, progress):
    """Commit an extent pagewise; preserve exact-existing and uncertain pages."""
    if progress.mapped_pages or progress.transaction_pages or progress.existing_pages:
        return "bad-state"
    for index in range(page_count):
        result = commit_page(index)
        if result is MapResult.COMMITTED:
            progress.transaction_pages.append(index)
            progress.mapped_pages += 1
            continue
        if result is MapResult.EXACT_UNCHANGED:
            progress.existing_pages.append(index)
            progress.mapped_pages += 1
            continue
        if result is MapResult.COMMITTED_UNLEDGERED:
            progress.uncertain_page = index
            progress.error = "postcommit-verification"
            return "mapping-recovery-required"
        progress.error = "page-commit"
        for owned_index in reversed(progress.transaction_pages):
            if not unmap_page(owned_index):
                progress.error = "rollback-page"
                return "rollback-required"
            progress.mapped_pages -= 1
        progress.transaction_pages.clear()
        return "map-failed"
    return "mapped"


@dataclass
class OwnedExtentProgress:
    mapped_pages: list[int] | None = None
    ledgered_pages: list[int] | None = None
    pending_ledger_page: int | None = None
    error: str = ""

    def __post_init__(self):
        if self.mapped_pages is None:
            self.mapped_pages = []
        if self.ledgered_pages is None:
            self.ledgered_pages = []


def map_owned_extent_pages(page_count, commit_page, ledger_page, unmap_page, progress):
    """Map empty AP-owned VA slots and ledger each page before advancing.

    Per-page ledger rows are intentional: the existing unmap API requires a
    ledger entry, so it cannot safely roll back a whole unledgered extent.
    Exact-existing mappings are rejected rather than adopted as transaction
    owned, because the ledger unmap path has no borrowed-mapping ownership bit.
    """
    if progress.mapped_pages or progress.ledgered_pages or progress.pending_ledger_page is not None:
        return "bad-state"
    for index in range(page_count):
        result = commit_page(index)
        if result is MapResult.EXACT_UNCHANGED:
            progress.error = "preexisting-mapping"
            for owned in reversed(progress.ledgered_pages):
                if not unmap_page(owned):
                    progress.error = "rollback-page"
                    return "rollback-required"
                progress.mapped_pages.remove(owned)
                progress.ledgered_pages.remove(owned)
            return "preexisting-mapping"
        if result is MapResult.COMMITTED_UNLEDGERED:
            progress.mapped_pages.append(index)
            progress.pending_ledger_page = index
            progress.error = "postcommit-ledger"
            return "committed-unledgered"
        if result is MapResult.FAILED:
            progress.error = "page-commit"
            for owned in reversed(progress.ledgered_pages):
                if not unmap_page(owned):
                    progress.error = "rollback-page"
                    return "rollback-required"
                progress.mapped_pages.remove(owned)
                progress.ledgered_pages.remove(owned)
            return "map-failed"
        progress.mapped_pages.append(index)
        if not ledger_page(index):
            progress.pending_ledger_page = index
            progress.error = "ledger-page"
            return "committed-unledgered"
        progress.ledgered_pages.append(index)
    progress.error = ""
    return "ledgered"


def required_ledger_records(resource_page_counts):
    """Return per-page ledger slots required by all AP-owned extents."""
    total = 0
    for page_count in resource_page_counts:
        if not isinstance(page_count, int) or page_count < 0:
            raise ValueError("page counts must be non-negative integers")
        total += page_count
    return total


def ledger_capacity_sufficient(resource_page_counts, capacity=256, current_count=0):
    """Preflight the initialized ledger capacity and current occupancy.

    The implementation has a hard 256-record ceiling, but paging_space_init
    accepts a smaller caller-provided capacity. Admission must reserve only
    the free slots remaining in that initialized ledger.
    """
    if not isinstance(capacity, int) or not 1 <= capacity <= 256:
        raise ValueError("capacity must be between 1 and 256 records")
    if not isinstance(current_count, int) or not 0 <= current_count <= capacity:
        raise ValueError("current_count must be within initialized capacity")
    required = required_ledger_records(resource_page_counts)
    return required <= capacity - current_count


def recover_owned_extent_ledger(progress, ledger_page):
    """Retry only the single mapped page whose ledger insertion did not finish."""
    if progress.pending_ledger_page is None:
        return "bad-state"
    page = progress.pending_ledger_page
    if page not in progress.mapped_pages or page in progress.ledgered_pages:
        return "inconsistent-record"
    if not ledger_page(page):
        progress.error = "ledger-page"
        return "committed-unledgered"
    progress.ledgered_pages.append(page)
    progress.pending_ledger_page = None
    progress.error = ""
    return "ledger-recovered"


class PersistentTransactionAbiTests(unittest.TestCase):
    def test_mapping_transaction_record_is_separate_and_fixed_size(self):
        header = Path("include/ap_trampoline.inc").read_text()
        self.assertIn("struc AP_TRAMPOLINE_MAP_TRANSACTION", header)
        self.assertIn("AP_TRAMPOLINE_MAP_TRANSACTION_size != 136", header)
        self.assertIn("AP_TRAMPOLINE_MAP_TXN_STATE_MAPPING_RECOVERY", header)
        self.assertIn("AP_TRAMPOLINE_MAP_TXN_STATE_COMMITTED_UNLEDGERED", header)
        self.assertIn("AP_TRAMPOLINE_MAP_TXN_STATE_LEDGER_PARTIAL", header)
        self.assertIn("AP_TRAMPOLINE_MAP_TXN_STATE_ROLLBACK_REQUIRED", header)

    def test_existing_resource_record_abi_remains_unchanged(self):
        header = Path("include/ap_trampoline.inc").read_text()
        self.assertIn("AP_TRAMPOLINE_RESOURCE_RECORD_size != 96", header)
        self.assertIn("AP_TRAMPOLINE_VALIDATE_CONTEXT_size != 128", header)

    def test_journal_contains_separate_mapping_and_ledger_progress(self):
        header = Path("include/ap_trampoline.inc").read_text()
        for field in ("stack_mapped_count", "cpu_local_mapped_count",
                      "stack_ledgered_count", "cpu_local_ledgered_count",
                      "pending_virtual_address", "pending_physical_address",
                      "generation", "pending_kind"):
            self.assertRegex(header, rf"\.{field}:\s+res[qd] 1")


class LedgerCapacityTests(unittest.TestCase):
    def test_maximum_sized_ap_uses_twenty_ledger_records(self):
        # 64 KiB stack (16 pages) plus 16 KiB CPU-local extent (4 pages).
        self.assertEqual(required_ledger_records([16, 4]), 20)

    def test_twelve_maximum_sized_aps_fit_fixed_ledger(self):
        self.assertTrue(ledger_capacity_sufficient([20] * 12, 256))

    def test_thirteen_maximum_sized_aps_exceed_fixed_ledger(self):
        self.assertFalse(ledger_capacity_sufficient([20] * 13, 256))

    def test_capacity_preflight_accounts_for_mixed_resource_sizes(self):
        self.assertTrue(ledger_capacity_sufficient([20] * 10 + [8] * 5, 256))
        self.assertFalse(ledger_capacity_sufficient([20] * 10 + [12] * 5, 256))

    def test_invalid_page_count_is_rejected(self):
        with self.assertRaises(ValueError):
            required_ledger_records([4, -1])

    def test_invalid_capacity_is_rejected(self):
        for capacity in (0, -1, 257):
            with self.subTest(capacity=capacity), self.assertRaises(ValueError):
                ledger_capacity_sufficient([4], capacity)

    def test_configured_capacity_may_be_below_hard_limit(self):
        self.assertTrue(ledger_capacity_sufficient([4, 2], 8))
        self.assertFalse(ledger_capacity_sufficient([4, 2], 5))

    def test_preflight_accounts_for_existing_ledger_occupancy(self):
        self.assertTrue(ledger_capacity_sufficient([16, 4], 256, 236))
        self.assertFalse(ledger_capacity_sufficient([16, 4], 256, 237))

    def test_preflight_rejects_corrupt_current_occupancy(self):
        with self.assertRaises(ValueError):
            ledger_capacity_sufficient([1], 8, 9)


class MappingTransactionTests(unittest.TestCase):
    def run_case(self, stack=MapResult.COMMITTED, local=MapResult.COMMITTED,
                 unmap=True, ledgers=(True, True)):
        calls = []
        record = Record()
        result = publish(record,
            lambda: (calls.append("map-stack"), stack)[1],
            lambda: (calls.append("map-local"), local)[1],
            lambda: (calls.append("unmap-stack"), unmap)[1],
            lambda: (calls.append("ledger-stack"), ledgers[0])[1],
            lambda: (calls.append("ledger-local"), ledgers[1])[1])
        return record, result, calls

    def test_pagewise_extent_tracks_new_and_exact_existing_pages(self):
        progress = ExtentProgress()
        results = [MapResult.COMMITTED, MapResult.EXACT_UNCHANGED, MapResult.COMMITTED]
        out = map_extent_pages(3, lambda i: results[i], lambda _: True, progress)
        self.assertEqual(out, "mapped")
        self.assertEqual(progress.mapped_pages, 3)
        self.assertEqual(progress.transaction_pages, [0, 2])
        self.assertEqual(progress.existing_pages, [1])

    def test_pagewise_extent_failure_rolls_back_only_new_pages(self):
        progress = ExtentProgress()
        results = [MapResult.COMMITTED, MapResult.EXACT_UNCHANGED, MapResult.FAILED]
        removed = []
        out = map_extent_pages(3, lambda i: results[i],
                               lambda i: removed.append(i) or True, progress)
        self.assertEqual(out, "map-failed")
        self.assertEqual(removed, [0])
        self.assertEqual(progress.mapped_pages, 1)
        self.assertEqual(progress.existing_pages, [1])

    def test_pagewise_extent_rollback_failure_is_preserved(self):
        progress = ExtentProgress()
        results = [MapResult.COMMITTED, MapResult.FAILED]
        out = map_extent_pages(2, lambda i: results[i],
                               lambda _: False, progress)
        self.assertEqual(out, "rollback-required")
        self.assertEqual(progress.transaction_pages, [0])
        self.assertEqual(progress.mapped_pages, 1)

    def test_pagewise_postcommit_uncertainty_stops_without_rollback(self):
        progress = ExtentProgress()
        results = [MapResult.COMMITTED, MapResult.COMMITTED_UNLEDGERED, MapResult.COMMITTED]
        removed = []
        out = map_extent_pages(3, lambda i: results[i],
                               lambda i: removed.append(i) or True, progress)
        self.assertEqual(out, "mapping-recovery-required")
        self.assertEqual(progress.uncertain_page, 1)
        self.assertEqual(progress.transaction_pages, [0])
        self.assertEqual(removed, [])

    def test_pagewise_extent_rejects_replay(self):
        progress = ExtentProgress()
        map_extent_pages(1, lambda _: MapResult.COMMITTED, lambda _: True, progress)
        self.assertEqual(map_extent_pages(1, lambda _: MapResult.COMMITTED,
                                          lambda _: True, progress), "bad-state")

    def test_pagewise_exact_existing_is_never_unmapped(self):
        progress = ExtentProgress()
        removed = []
        out = map_extent_pages(2, lambda _: MapResult.EXACT_UNCHANGED,
                               lambda i: removed.append(i) or True, progress)
        self.assertEqual(out, "mapped")
        self.assertEqual(progress.transaction_pages, [])
        self.assertEqual(progress.existing_pages, [0, 1])
        self.assertEqual(removed, [])

    def test_owned_extent_ledgers_each_page_before_next_commit(self):
        progress = OwnedExtentProgress()
        calls = []
        out = map_owned_extent_pages(3,
            lambda i: calls.append(("map", i)) or MapResult.COMMITTED,
            lambda i: calls.append(("ledger", i)) or True,
            lambda i: calls.append(("unmap", i)) or True, progress)
        self.assertEqual(out, "ledgered")
        self.assertEqual(progress.mapped_pages, [0, 1, 2])
        self.assertEqual(progress.ledgered_pages, [0, 1, 2])
        self.assertEqual(calls, [("map", 0), ("ledger", 0), ("map", 1), ("ledger", 1), ("map", 2), ("ledger", 2)])

    def test_owned_extent_rejects_preexisting_mapping(self):
        progress = OwnedExtentProgress()
        removed = []
        results = [MapResult.COMMITTED, MapResult.EXACT_UNCHANGED]
        out = map_owned_extent_pages(2, lambda i: results[i], lambda _: True,
                                     lambda i: removed.append(i) or True, progress)
        self.assertEqual(out, "preexisting-mapping")
        self.assertEqual(removed, [0])
        self.assertEqual(progress.mapped_pages, [])
        self.assertEqual(progress.ledgered_pages, [])

    def test_owned_extent_ledger_failure_stops_with_one_pending_page(self):
        progress = OwnedExtentProgress()
        out = map_owned_extent_pages(3, lambda _: MapResult.COMMITTED,
                                     lambda i: i == 0, lambda _: True, progress)
        self.assertEqual(out, "committed-unledgered")
        self.assertEqual(progress.mapped_pages, [0, 1])
        self.assertEqual(progress.ledgered_pages, [0])
        self.assertEqual(progress.pending_ledger_page, 1)

    def test_owned_extent_ledger_recovery_retries_only_pending_page(self):
        progress = OwnedExtentProgress(mapped_pages=[0, 1], ledgered_pages=[0], pending_ledger_page=1)
        calls = []
        out = recover_owned_extent_ledger(progress, lambda i: calls.append(i) or True)
        self.assertEqual(out, "ledger-recovered")
        self.assertEqual(calls, [1])
        self.assertEqual(progress.ledgered_pages, [0, 1])
        self.assertIsNone(progress.pending_ledger_page)

    def test_owned_extent_rollback_failure_preserves_remaining_ledgered_pages(self):
        progress = OwnedExtentProgress()
        results = [MapResult.COMMITTED, MapResult.COMMITTED, MapResult.FAILED]
        removed = []
        def unmap(index):
            removed.append(index)
            return index == 1
        out = map_owned_extent_pages(3, lambda i: results[i], lambda _: True,
                                     unmap, progress)
        self.assertEqual(out, "rollback-required")
        self.assertEqual(removed, [1, 0])
        self.assertEqual(progress.mapped_pages, [0])
        self.assertEqual(progress.ledgered_pages, [0])

    def test_owned_extent_commit_failure_rolls_back_ledgered_pages(self):
        progress = OwnedExtentProgress()
        results = [MapResult.COMMITTED, MapResult.FAILED]
        removed = []
        out = map_owned_extent_pages(2, lambda i: results[i], lambda _: True,
                                     lambda i: removed.append(i) or True, progress)
        self.assertEqual(out, "map-failed")
        self.assertEqual(removed, [0])
        self.assertEqual(progress.mapped_pages, [])
        self.assertEqual(progress.ledgered_pages, [])

    def test_happy_path(self):
        r, out, calls = self.run_case()
        self.assertEqual((out, r.state, r.ledgered_extents), ("ready-for-initialization", State.LEDGERED, 2))
        self.assertEqual(calls, ["map-stack", "map-local", "ledger-stack", "ledger-local"])

    def test_stack_map_failure(self):
        r, out, calls = self.run_case(stack=MapResult.FAILED)
        self.assertEqual((out, r.state), ("map-failed", State.ALLOCATED))
        self.assertEqual(calls, ["map-stack"])

    def test_local_failure_rolls_back_new_stack(self):
        r, out, calls = self.run_case(local=MapResult.FAILED)
        self.assertEqual((out, r.state, r.stack_mapped), ("map-failed", State.ALLOCATED, False))
        self.assertEqual(calls[-1], "unmap-stack")

    def test_local_failure_rollback_failure_is_preserved(self):
        r, out, _ = self.run_case(local=MapResult.FAILED, unmap=False)
        self.assertEqual((out, r.state, r.stack_mapped), ("rollback-required", State.ROLLBACK_REQUIRED, True))

    def test_existing_stack_is_not_unmapped_on_local_failure(self):
        r, out, calls = self.run_case(stack=MapResult.EXACT_UNCHANGED, local=MapResult.FAILED)
        self.assertEqual((out, r.state, r.stack_mapped), ("map-failed", State.ALLOCATED, True))
        self.assertNotIn("unmap-stack", calls)

    def test_existing_exact_maps_can_be_ledgered(self):
        r, out, _ = self.run_case(stack=MapResult.EXACT_UNCHANGED, local=MapResult.EXACT_UNCHANGED)
        self.assertEqual((out, r.state), ("ready-for-initialization", State.LEDGERED))

    def test_stack_ledger_failure_keeps_both_mappings(self):
        r, out, _ = self.run_case(ledgers=(False, True))
        self.assertEqual((out, r.state, r.ledgered_extents), ("committed-unledgered", State.COMMITTED_UNLEDGERED, 0))
        self.assertTrue(r.stack_mapped and r.local_mapped)

    def test_local_ledger_failure_records_partial_ledger(self):
        r, out, _ = self.run_case(ledgers=(True, False))
        self.assertEqual((out, r.state, r.ledgered_extents), ("ledger-partial", State.LEDGER_PARTIAL, 1))
        self.assertTrue(r.stack_mapped and r.local_mapped)

    def test_retry_from_committed_state_is_rejected(self):
        r, _, _ = self.run_case(ledgers=(False, True))
        self.assertEqual(publish(r, lambda: MapResult.COMMITTED, lambda: MapResult.COMMITTED,
                                 lambda: True, lambda: True, lambda: True), "bad-state")

    def test_retry_from_ledgered_state_is_rejected(self):
        r, _, _ = self.run_case()
        self.assertEqual(publish(r, lambda: MapResult.COMMITTED, lambda: MapResult.COMMITTED,
                                 lambda: True, lambda: True, lambda: True), "bad-state")

    def test_no_ledger_before_both_maps(self):
        r, _, calls = self.run_case(local=MapResult.FAILED)
        self.assertFalse(any(c.startswith("ledger") for c in calls))

    def test_map_order_is_stack_then_local(self):
        _, _, calls = self.run_case()
        self.assertLess(calls.index("map-stack"), calls.index("map-local"))

    def test_ledger_order_is_stack_then_local(self):
        _, _, calls = self.run_case()
        self.assertLess(calls.index("ledger-stack"), calls.index("ledger-local"))

    def test_no_unmap_after_ledger_failure(self):
        _, _, calls = self.run_case(ledgers=(False, True))
        self.assertNotIn("unmap-stack", calls)

    def test_no_unmap_after_partial_ledger(self):
        _, _, calls = self.run_case(ledgers=(True, False))
        self.assertNotIn("unmap-stack", calls)

    def test_failure_diagnostic_for_stack_ledger(self):
        r, _, _ = self.run_case(ledgers=(False, True))
        self.assertEqual(r.error, "ledger-stack")

    def test_failure_diagnostic_for_local_ledger(self):
        r, _, _ = self.run_case(ledgers=(True, False))
        self.assertEqual(r.error, "ledger-local")

    def test_rollback_diagnostic(self):
        r, _, _ = self.run_case(local=MapResult.FAILED, unmap=False)
        self.assertEqual(r.error, "stack-unmap")

    def test_stack_only_committed_flag(self):
        r, _, _ = self.run_case(stack=MapResult.COMMITTED, local=MapResult.FAILED)
        self.assertFalse(r.stack_mapped)
        self.assertFalse(r.stack_owned_by_transaction)

    def test_unchanged_stack_ownership_not_claimed(self):
        r, _, _ = self.run_case(stack=MapResult.EXACT_UNCHANGED, local=MapResult.FAILED)
        self.assertFalse(r.stack_owned_by_transaction)

    def test_new_local_mapping_ownership_recorded(self):
        r, _, _ = self.run_case()
        self.assertTrue(r.local_owned_by_transaction)

    def test_success_clears_diagnostic(self):
        r, _, _ = self.run_case()
        self.assertEqual(r.error, "")


    def test_stack_postcommit_uncertainty_requires_mapping_recovery(self):
        r, out, calls = self.run_case(stack=MapResult.COMMITTED_UNLEDGERED)
        self.assertEqual((out, r.state, r.stack_mapped, r.local_mapped),
                         ("mapping-recovery-required", State.MAPPING_RECOVERY_REQUIRED, True, False))
        self.assertEqual(calls, ["map-stack"])

    def test_local_postcommit_uncertainty_preserves_both_mappings(self):
        r, out, calls = self.run_case(local=MapResult.COMMITTED_UNLEDGERED)
        self.assertEqual((out, r.state, r.stack_mapped, r.local_mapped),
                         ("mapping-recovery-required", State.MAPPING_RECOVERY_REQUIRED, True, True))
        self.assertEqual(calls, ["map-stack", "map-local"])

    def test_mapping_recovery_revalidates_and_completes_then_ledgers(self):
        r, _, _ = self.run_case(local=MapResult.COMMITTED_UNLEDGERED)
        calls = []
        out = recover_mapping(r, lambda: calls.append("verify-stack") or True,
                              lambda: calls.append("map-local") or MapResult.COMMITTED,
                              lambda: calls.append("verify-local") or True,
                              lambda: calls.append("ledger-stack") or True,
                              lambda: calls.append("ledger-local") or True)
        self.assertEqual(out, "ready-for-initialization")
        self.assertEqual(calls, ["verify-stack", "verify-local", "ledger-stack", "ledger-local"])
        self.assertEqual(r.state, State.LEDGERED)

    def test_mapping_recovery_does_not_ledger_unverified_mapping(self):
        r, _, _ = self.run_case(local=MapResult.COMMITTED_UNLEDGERED)
        calls = []
        out = recover_mapping(r, lambda: True, lambda: MapResult.COMMITTED,
                              lambda: calls.append("verify-local") or False,
                              lambda: calls.append("ledger-stack") or True,
                              lambda: calls.append("ledger-local") or True)
        self.assertEqual(out, "mapping-recovery-required")
        self.assertEqual(calls, ["verify-local"])
        self.assertEqual(r.state, State.MAPPING_RECOVERY_REQUIRED)

    def test_mapping_recovery_can_finish_missing_local_mapping(self):
        r, _, _ = self.run_case(stack=MapResult.COMMITTED_UNLEDGERED)
        calls = []
        out = recover_mapping(r, lambda: True,
                              lambda: calls.append("map-local") or MapResult.COMMITTED,
                              lambda: calls.append("verify-local") or True,
                              lambda: calls.append("ledger-stack") or True,
                              lambda: calls.append("ledger-local") or True)
        self.assertEqual(out, "ready-for-initialization")
        self.assertEqual(calls, ["map-local", "verify-local", "ledger-stack", "ledger-local"])

    def test_recovery_retries_ledger_only(self):
        r, _, calls = self.run_case(ledgers=(False, True))
        recovery_calls = []
        out = recover_ledger(r, lambda: recovery_calls.append("stack") or True,
                             lambda: recovery_calls.append("local") or True)
        self.assertEqual(out, "ready-for-initialization")
        self.assertEqual(recovery_calls, ["stack", "local"])
        self.assertNotIn("map-stack", recovery_calls)
        self.assertEqual(r.state, State.LEDGERED)

    def test_partial_ledger_recovery_does_not_duplicate_stack_entry(self):
        r, _, _ = self.run_case(ledgers=(True, False))
        calls = []
        out = recover_ledger(r, lambda: calls.append("stack") or True,
                             lambda: calls.append("local") or True)
        self.assertEqual(out, "ready-for-initialization")
        self.assertEqual(calls, ["local"])

    def test_recovery_failure_preserves_partial_state(self):
        r, _, _ = self.run_case(ledgers=(True, False))
        out = recover_ledger(r, lambda: True, lambda: False)
        self.assertEqual((out, r.state, r.ledgered_extents, r.error),
                         ("recovery-required", State.LEDGER_PARTIAL, 1, "ledger-local"))

    def test_recovery_rejects_allocated_state(self):
        r = Record()
        self.assertEqual(recover_ledger(r, lambda: True, lambda: True), "bad-state")

    def test_initialization_requires_ledgered_state(self):
        r = Record()
        calls = []
        self.assertEqual(initialize(r, lambda: calls.append("resolve"), lambda *_: True), "bad-state")
        self.assertEqual(calls, [])

    def test_initialization_requires_two_verified_aliases(self):
        r, _, _ = self.run_case()
        self.assertEqual(initialize(r, lambda: ["stack-alias", None], lambda *_: True), "alias-rejected")
        self.assertEqual(r.error, "writable-wb-alias")

    def test_initialization_uses_verified_aliases(self):
        r, _, _ = self.run_case()
        seen = []
        out = initialize(r, lambda: ["stack-wb-rw", "local-wb-rw"],
                          lambda stack, local: seen.extend((stack, local)) or True)
        self.assertEqual(out, "initialized")
        self.assertEqual(seen, ["stack-wb-rw", "local-wb-rw"])

    def test_initialization_failure_is_reported(self):
        r, _, _ = self.run_case()
        self.assertEqual(initialize(r, lambda: [1, 2], lambda *_: False), "initialization-failed")
        self.assertEqual(r.error, "initialization-failed")


if __name__ == "__main__":
    unittest.main(verbosity=2)
