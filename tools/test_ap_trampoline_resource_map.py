#!/usr/bin/env python3
"""Reference transaction tests for AP resource mapping publication."""
from __future__ import annotations

from dataclasses import dataclass
from enum import Enum, auto
import unittest


class State(Enum):
    ALLOCATED = auto()
    MAPPING_STACK = auto()
    MAPPING_LOCAL = auto()
    MAPPINGS_COMMITTED = auto()
    LEDGER_PARTIAL = auto()
    COMMITTED_UNLEDGERED = auto()
    LEDGERED = auto()
    ROLLBACK_REQUIRED = auto()


class MapResult(Enum):
    COMMITTED = auto()
    EXACT_UNCHANGED = auto()
    FAILED = auto()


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
    record.stack_mapped = True
    record.stack_owned_by_transaction = result is MapResult.COMMITTED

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
    record.local_mapped = True
    record.local_owned_by_transaction = result is MapResult.COMMITTED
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


if __name__ == "__main__":
    unittest.main(verbosity=2)
