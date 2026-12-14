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


class TransactionState(Enum):
    EMPTY = auto()
    PREPARED = auto()
    MAPPING_STACK = auto()
    MAPPING_CPU_LOCAL = auto()
    MAPPING_RECOVERY_REQUIRED = auto()
    COMMITTED_UNLEDGERED = auto()
    LEDGER_PARTIAL = auto()
    LEDGERED = auto()
    ROLLBACK_REQUIRED = auto()


@dataclass
class MappingTransaction:
    resource_record: int
    space_info: int
    space_context: int
    generation: int
    stack_virtual: int
    stack_physical: int
    stack_pages: int
    local_virtual: int
    local_physical: int
    local_pages: int
    state: TransactionState = TransactionState.EMPTY
    stack_mapped: list[int] | None = None
    stack_ledgered: list[int] | None = None
    local_mapped: list[int] | None = None
    local_ledgered: list[int] | None = None
    pending: tuple[str, int, int, int] | None = None
    error: str = ""

    def __post_init__(self):
        for field in ("stack_mapped", "stack_ledgered", "local_mapped", "local_ledgered"):
            if getattr(self, field) is None:
                setattr(self, field, [])


def _valid_canonical_extent(base, pages, width):
    if not isinstance(base, int) or not isinstance(pages, int) or pages <= 0:
        return False
    if base < 0 or base & 0xFFF or width not in (48, 57):
        return False
    end = base + pages * 4096 - 1
    if end >= 1 << 64:
        return False
    sign = 1 << (width - 1)
    mask = (1 << width) - 1
    def canonical(value):
        low = value & mask
        expected = low | (((1 << 64) - 1) ^ mask) if low & sign else low
        return value == expected
    return canonical(base) and canonical(end) and ((base >> (width - 1)) & 1) == ((end >> (width - 1)) & 1)


def prepare_mapping_transaction(tx, width=48, ledger_capacity=256, ledger_count=0):
    """Validate and seal the transaction identity before any page-table edit."""
    if tx.state is not TransactionState.EMPTY:
        return "bad-state"
    if not all(isinstance(v, int) and v > 0 for v in
               (tx.resource_record, tx.space_info, tx.space_context, tx.generation)):
        return "invalid-identity"
    if not _valid_canonical_extent(tx.stack_virtual, tx.stack_pages, width) or \
       not _valid_canonical_extent(tx.local_virtual, tx.local_pages, width):
        return "invalid-virtual-extent"
    for base, pages in ((tx.stack_physical, tx.stack_pages),
                        (tx.local_physical, tx.local_pages)):
        if not isinstance(base, int) or base <= 0 or base & 0xFFF or \
           base + pages * 4096 > 1 << 52:
            return "invalid-physical-extent"
    stack_end = tx.stack_virtual + tx.stack_pages * 4096
    local_end = tx.local_virtual + tx.local_pages * 4096
    if tx.stack_virtual < local_end and tx.local_virtual < stack_end:
        return "virtual-overlap"
    if not ledger_capacity_sufficient([tx.stack_pages, tx.local_pages],
                                      ledger_capacity, ledger_count):
        return "ledger-capacity"
    tx.state = TransactionState.PREPARED
    return "prepared"


def _rollback_transaction(tx, unmap_page):
    for kind, mapped, ledgered in (
        ("cpu-local", tx.local_mapped, tx.local_ledgered),
        ("stack", tx.stack_mapped, tx.stack_ledgered),
    ):
        for index in reversed(list(ledgered)):
            va = (tx.local_virtual if kind == "cpu-local" else tx.stack_virtual) + index * 4096
            if not unmap_page(kind, index, va):
                tx.state, tx.error = TransactionState.ROLLBACK_REQUIRED, "rollback-page"
                return False
            mapped.remove(index)
            ledgered.remove(index)
    return True


def map_resource_transaction(tx, commit_page, ledger_page, unmap_page):
    """Map and ledger each page immediately; retain durable recovery facts."""
    if tx.state is not TransactionState.PREPARED:
        return "bad-state"
    for kind, va_base, pa_base, count, mapped, ledgered, state in (
        ("stack", tx.stack_virtual, tx.stack_physical, tx.stack_pages,
         tx.stack_mapped, tx.stack_ledgered, TransactionState.MAPPING_STACK),
        ("cpu-local", tx.local_virtual, tx.local_physical, tx.local_pages,
         tx.local_mapped, tx.local_ledgered, TransactionState.MAPPING_CPU_LOCAL),
    ):
        tx.state = state
        for index in range(count):
            if index in mapped:
                continue
            va, pa = va_base + index * 4096, pa_base + index * 4096
            result = commit_page(kind, index, va, pa)
            if result is MapResult.EXACT_UNCHANGED:
                tx.error = "preexisting-mapping"
                if _rollback_transaction(tx, unmap_page):
                    tx.state = TransactionState.PREPARED
                    return "preexisting-mapping"
                return "rollback-required"
            if result is MapResult.FAILED:
                tx.error = "page-commit"
                if _rollback_transaction(tx, unmap_page):
                    tx.state = TransactionState.PREPARED
                    return "map-failed"
                return "rollback-required"
            mapped.append(index)
            if result is MapResult.COMMITTED_UNLEDGERED:
                tx.pending = (kind, index, va, pa)
                tx.state, tx.error = TransactionState.MAPPING_RECOVERY_REQUIRED, "postcommit-verification"
                return "mapping-recovery-required"
            if not ledger_page(kind, index, va, pa):
                tx.pending = (kind, index, va, pa)
                tx.state = (TransactionState.COMMITTED_UNLEDGERED
                            if not tx.stack_ledgered and kind == "stack"
                            else TransactionState.LEDGER_PARTIAL)
                tx.error = "ledger-page"
                return "committed-unledgered"
            ledgered.append(index)
    tx.state, tx.error = TransactionState.LEDGERED, ""
    return "ledgered"


def recover_transaction_mapping(tx, verify_page, ledger_page):
    """Verify an uncertain PTE commit before publishing its ledger row."""
    if tx.state is not TransactionState.MAPPING_RECOVERY_REQUIRED or tx.pending is None:
        return "bad-state"
    kind, index, va, pa = tx.pending
    mapped = tx.stack_mapped if kind == "stack" else tx.local_mapped
    ledgered = tx.stack_ledgered if kind == "stack" else tx.local_ledgered
    if index not in mapped or index in ledgered:
        return "inconsistent-record"
    if not verify_page(kind, index, va, pa):
        tx.error = "verify-pending-mapping"
        return "mapping-recovery-required"
    if not ledger_page(kind, index, va, pa):
        tx.state, tx.error = TransactionState.COMMITTED_UNLEDGERED, "ledger-page"
        return "committed-unledgered"
    ledgered.append(index)
    tx.pending = None
    tx.error = ""
    tx.state = TransactionState.PREPARED
    return "mapping-recovered"


def recover_transaction_ledger(tx, ledger_page):
    """Retry exactly the pending ledger insert; never repeat a PTE commit."""
    if tx.state not in (TransactionState.COMMITTED_UNLEDGERED, TransactionState.LEDGER_PARTIAL) or tx.pending is None:
        return "bad-state"
    kind, index, va, pa = tx.pending
    mapped = tx.stack_mapped if kind == "stack" else tx.local_mapped
    ledgered = tx.stack_ledgered if kind == "stack" else tx.local_ledgered
    if index not in mapped or index in ledgered:
        return "inconsistent-record"
    if not ledger_page(kind, index, va, pa):
        tx.error = "ledger-page"
        return "recovery-required"
    ledgered.append(index)
    tx.pending = None
    tx.error = ""
    # The transaction may have stopped in the middle of either extent. Resume
    # only pages after the recovered index; callers use the continuation API.
    tx.state = TransactionState.PREPARED
    return "ledger-recovered"


class TransactionOrchestrationTests(unittest.TestCase):
    def make_tx(self, **overrides):
        values = dict(resource_record=0x1000, space_info=0x2000, space_context=0x3000,
                      generation=7, stack_virtual=0xFFFF800000100000,
                      stack_physical=0x400000, stack_pages=2,
                      local_virtual=0xFFFF800000200000,
                      local_physical=0x500000, local_pages=1)
        values.update(overrides)
        tx = MappingTransaction(**values)
        self.assertEqual(prepare_mapping_transaction(tx), "prepared")
        return tx

    def test_preflight_binds_identity_and_extent_capacity_before_mapping(self):
        tx = MappingTransaction(0x1000, 0x2000, 0x3000, 1,
                                0xFFFF800000100000, 0x400000, 2,
                                0xFFFF800000200000, 0x500000, 1)
        self.assertEqual(prepare_mapping_transaction(tx, ledger_capacity=2), "ledger-capacity")
        self.assertEqual(tx.state, TransactionState.EMPTY)

    def test_preflight_rejects_overlapping_virtual_extents(self):
        tx = MappingTransaction(0x1000, 0x2000, 0x3000, 1,
                                0xFFFF800000100000, 0x400000, 2,
                                0xFFFF800000101000, 0x500000, 1)
        self.assertEqual(prepare_mapping_transaction(tx), "virtual-overlap")

    def test_preflight_rejects_noncanonical_virtual_extent(self):
        tx = MappingTransaction(0x1000, 0x2000, 0x3000, 1,
                                0x0000800000000000, 0x400000, 1,
                                0xFFFF800000200000, 0x500000, 1)
        self.assertEqual(prepare_mapping_transaction(tx), "invalid-virtual-extent")

    def test_maps_and_ledgers_each_page_before_next_page(self):
        tx = self.make_tx()
        calls = []
        out = map_resource_transaction(
            tx,
            lambda k, i, va, pa: calls.append(("map", k, i, va, pa)) or MapResult.COMMITTED,
            lambda k, i, va, pa: calls.append(("ledger", k, i, va, pa)) or True,
            lambda *_: True)
        self.assertEqual(out, "ledgered")
        self.assertEqual(tx.state, TransactionState.LEDGERED)
        self.assertEqual([x[:3] for x in calls], [
            ("map", "stack", 0), ("ledger", "stack", 0),
            ("map", "stack", 1), ("ledger", "stack", 1),
            ("map", "cpu-local", 0), ("ledger", "cpu-local", 0)])

    def test_ledger_failure_preserves_pending_page_and_resumes_without_remap(self):
        tx = self.make_tx()
        calls = []
        fail_once = {"yes": True}
        def ledger(k, i, va, pa):
            calls.append(("ledger", k, i))
            if fail_once["yes"]:
                fail_once["yes"] = False
                return False
            return True
        out = map_resource_transaction(
            tx, lambda k, i, va, pa: calls.append(("map", k, i)) or MapResult.COMMITTED,
            ledger, lambda *_: True)
        self.assertEqual(out, "committed-unledgered")
        self.assertEqual(tx.pending[:2], ("stack", 0))
        self.assertEqual(recover_transaction_ledger(tx, ledger), "ledger-recovered")
        self.assertEqual(map_resource_transaction(
            tx, lambda k, i, va, pa: calls.append(("map-retry", k, i)) or MapResult.COMMITTED,
            ledger, lambda *_: True), "ledgered")
        self.assertNotIn(("map-retry", "stack", 0), calls)
        self.assertIn(("map-retry", "stack", 1), calls)
        self.assertEqual(tx.stack_ledgered, [0, 1])
        self.assertEqual(tx.local_ledgered, [0])

    def test_uncertain_commit_requires_mapping_verification_before_ledger(self):
        tx = self.make_tx()
        calls = []
        out = map_resource_transaction(
            tx, lambda *_: MapResult.COMMITTED_UNLEDGERED,
            lambda *args: calls.append(("ledger", args)) or True,
            lambda *_: True)
        self.assertEqual(out, "mapping-recovery-required")
        self.assertEqual(tx.state, TransactionState.MAPPING_RECOVERY_REQUIRED)
        self.assertEqual(calls, [])
        self.assertEqual(recover_transaction_mapping(
            tx, lambda *args: calls.append(("verify", args)) or True,
            lambda *args: calls.append(("ledger", args)) or True), "mapping-recovered")
        self.assertEqual([c[0] for c in calls], ["verify", "ledger"])

    def test_uncertain_commit_verification_failure_never_ledgers(self):
        tx = self.make_tx()
        map_resource_transaction(tx, lambda *_: MapResult.COMMITTED_UNLEDGERED,
                                 lambda *_: self.fail("ledger before verification"), lambda *_: True)
        self.assertEqual(recover_transaction_mapping(
            tx, lambda *_: False, lambda *_: self.fail("ledger after failed verification")),
            "mapping-recovery-required")
        self.assertEqual(tx.state, TransactionState.MAPPING_RECOVERY_REQUIRED)

    def test_preexisting_mapping_rolls_back_only_transaction_owned_pages(self):
        tx = self.make_tx()
        calls = []
        results = [MapResult.COMMITTED, MapResult.EXACT_UNCHANGED]
        out = map_resource_transaction(
            tx, lambda *_: results.pop(0), lambda *_: True,
            lambda kind, index, va: calls.append((kind, index, va)) or True)
        self.assertEqual(out, "preexisting-mapping")
        self.assertEqual(calls, [("stack", 0, tx.stack_virtual)])
        self.assertEqual(tx.stack_mapped, [])

    def test_rollback_failure_retains_transaction_and_ledger_facts(self):
        tx = self.make_tx()
        results = [MapResult.COMMITTED, MapResult.FAILED]
        out = map_resource_transaction(tx, lambda *_: results.pop(0), lambda *_: True,
                                       lambda *_: False)
        self.assertEqual(out, "rollback-required")
        self.assertEqual(tx.state, TransactionState.ROLLBACK_REQUIRED)
        self.assertEqual(tx.stack_mapped, [0])
        self.assertEqual(tx.stack_ledgered, [0])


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

    def test_mapping_adapter_context_has_fixed_abi(self):
        header = Path("include/ap_trampoline.inc").read_text()
        self.assertIn("struc AP_TRAMPOLINE_MAP_ADAPTER_CONTEXT", header)
        self.assertIn("AP_TRAMPOLINE_MAP_ADAPTER_CONTEXT_size != 40", header)
        for field in ("map_page", "verify_page", "cookie", "unmap_context", "flags", "reserved"):
            self.assertRegex(header, rf"\.{field}:\s+res[qd] 1")

    def test_mapping_callback_results_distinguish_uncertain_and_existing(self):
        header = Path("include/ap_trampoline.inc").read_text()
        self.assertIn("AP_TRAMPOLINE_MAP_ADAPTER_RESULT_COMMITTED    0", header)
        self.assertIn("AP_TRAMPOLINE_MAP_ADAPTER_RESULT_UNCERTAIN    1", header)
        self.assertIn("AP_TRAMPOLINE_MAP_ADAPTER_RESULT_FAILED       2", header)
        self.assertIn("AP_TRAMPOLINE_MAP_ADAPTER_RESULT_EXISTING     3", header)

    def test_mapping_verifier_distinguishes_absent_present_and_conflict(self):
        header = Path("include/ap_trampoline.inc").read_text()
        self.assertIn("AP_TRAMPOLINE_MAP_ADAPTER_VERIFY_PRESENT      1", header)
        self.assertIn("AP_TRAMPOLINE_MAP_ADAPTER_VERIFY_ABSENT       0", header)
        self.assertIn("AP_TRAMPOLINE_MAP_ADAPTER_VERIFY_CONFLICT     2", header)

    def test_adapter_context_requires_mapping_and_verification_callbacks(self):
        header = Path("include/ap_trampoline.inc").read_text()
        self.assertIn(".map_page:", header)
        self.assertIn(".verify_page:", header)
        self.assertIn("AP_TRAMPOLINE_MAP_ADAPTER_CONTEXT_VALID", header)
        self.assertIn(".unmap_context:", header)

    def test_adapter_contract_forbids_adopting_preexisting_ap_mappings(self):
        header = Path("include/ap_trampoline.inc").read_text()
        self.assertIn("Exact-existing translations are rejected", header)
        self.assertIn("borrowed-mapping ownership representation", header)


class RuntimeMappingAdapterSourceTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.source = Path("kernel/cpu/ap_trampoline_resources.asm").read_text()
        cls.mapper = cls.source.split("ap_trampoline_resources_map:", 1)[1]
        cls.rollback = cls.source.split("ap_trampoline_resources_map_rollback_internal:", 1)[1].split(
            "; ap_trampoline_resources_map(", 1)[0]

    def test_runtime_mapper_is_exported_and_uses_existing_paging_backends(self):
        self.assertIn("GLOBAL ap_trampoline_resources_map", self.source)
        self.assertIn("EXTERN paging_space_register_verified", self.source)
        self.assertIn("EXTERN paging_space_unmap_page", self.source)
        self.assertIn("EXTERN paging_space_validate_pair", self.source)
        self.assertIn("EXTERN paging_space_validate_ledger", self.source)

    def test_recovery_entrypoints_are_exported_and_share_full_preflight(self):
        for symbol in (
            "ap_trampoline_resources_map_recover",
            "ap_trampoline_resources_ledger_recover",
            "ap_trampoline_resources_map_rollback_recover",
        ):
            self.assertIn(f"GLOBAL {symbol}", self.source)
            self.assertIn(f"{symbol}:\n", self.source)
        self.assertIn("jmp ap_trampoline_resources_map_entry", self.mapper)
        self.assertIn("call paging_space_validate_pair", self.mapper)
        self.assertIn("call paging_space_validate_ledger", self.mapper)
        self.assertIn("PAGING_INFO.root_physical", self.mapper)
        self.assertIn("PAGING_SPACE_INFO.mappings_pointer", self.mapper)

    def test_fresh_journal_bypasses_pending_page_recovery(self):
        fresh = self.mapper.split(
            "mov dword [r12 + AP_TRAMPOLINE_MAP_TRANSACTION.reserved], 0",
            1,
        )[1].split(".map_recover_mapping_pending:", 1)[0]
        self.assertIn("jmp .map_begin", fresh)

    def test_mapping_recovery_verifies_before_retry_and_reverifies_commit(self):
        recover = self.mapper.split(".map_recover_mapping_pending:", 1)[1].split(
            ".map_recover_ledger_pending:", 1
        )[0]
        first_verify = recover.index("call qword [rbx + AP_TRAMPOLINE_MAP_ADAPTER_CONTEXT.verify_page]")
        map_call = recover.index("call qword [rbx + AP_TRAMPOLINE_MAP_ADAPTER_CONTEXT.map_page]")
        second_verify = recover.index(
            "call qword [rbx + AP_TRAMPOLINE_MAP_ADAPTER_CONTEXT.verify_page]", first_verify + 1
        )
        ledger = recover.index("call ap_trampoline_resources_register_map_page")
        self.assertLess(first_verify, map_call)
        self.assertLess(map_call, second_verify)
        self.assertLess(second_verify, ledger)
        self.assertIn("AP_TRAMPOLINE_MAP_ADAPTER_VERIFY_ABSENT", recover)
        self.assertIn("AP_TRAMPOLINE_MAP_ADAPTER_RESULT_FAILED", recover)
        self.assertIn(".map_recovery_pending_conflict", recover)

    def test_ledger_recovery_reverifies_pending_pte_and_never_replays_map(self):
        recover = self.mapper.split(".map_recover_ledger_pending:", 1)[1].split(
            ".map_begin:", 1
        )[0]
        verify = recover.index("call qword [rbx + AP_TRAMPOLINE_MAP_ADAPTER_CONTEXT.verify_page]")
        ledger = recover.index("call ap_trampoline_resources_register_map_page")
        self.assertLess(verify, ledger)
        self.assertNotIn("call qword [rbx + AP_TRAMPOLINE_MAP_ADAPTER_CONTEXT.map_page]", recover)
        self.assertIn(".map_ledger_recovery_blocked", recover)

    def test_rollback_recovery_uses_only_transaction_ledgered_pages(self):
        rollback_recover = self.mapper.split(".map_recover_rollback:", 1)[1].split(
            ".map_capacity:", 1
        )[0]
        self.assertIn("call ap_trampoline_resources_map_rollback_internal", rollback_recover)
        self.assertIn("AP_TRAMPOLINE_MAP_TXN_STATE_ROLLBACK_REQUIRED", self.mapper)
        self.assertIn("stack_mapped_count", self.mapper)
        self.assertIn("stack_ledgered_count", self.mapper)
        self.assertIn("cpu_local_mapped_count", self.mapper)
        self.assertIn("cpu_local_ledgered_count", self.mapper)

    def test_recovery_preflight_binds_pending_page_to_exact_extent_index(self):
        self.assertIn(".map_pending_stack_address:", self.mapper)
        self.assertIn(".map_pending_local_address:", self.mapper)
        self.assertIn("pending_virtual_address", self.mapper)
        self.assertIn("pending_physical_address", self.mapper)
        self.assertIn("AP_TRAMPOLINE_MAP_MODE_LEDGER_RECOVERY", self.mapper)
        self.assertIn("AP_TRAMPOLINE_MAP_MODE_MAPPING_RECOVERY", self.mapper)
        self.assertIn("AP_TRAMPOLINE_MAP_MODE_ROLLBACK", self.mapper)

    def test_recovery_api_cannot_start_from_empty_transaction(self):
        empty_gate = self.mapper.split("AP_TRAMPOLINE_MAP_TXN_STATE_EMPTY", 1)[1].split(
            ".map_resume:", 1
        )[0]
        self.assertIn("AP_TRAMPOLINE_MAP_MODE_INITIAL", empty_gate)
        self.assertIn("jne .map_state", empty_gate)

    def test_map_callback_runs_before_immediate_one_page_ledger_publication(self):
        stack_map = self.mapper.index("call qword [rbx + AP_TRAMPOLINE_MAP_ADAPTER_CONTEXT.map_page]")
        stack_commit = self.mapper.index(".map_stack_committed:", stack_map)
        stack_ledger = self.mapper.index("call ap_trampoline_resources_register_map_page", stack_commit)
        stack_next = self.mapper.index("jmp .map_stack_loop", stack_ledger)
        self.assertLess(stack_map, stack_commit)
        self.assertLess(stack_commit, stack_ledger)
        self.assertLess(stack_ledger, stack_next)
        local_map = self.mapper.index("call qword [rbx + AP_TRAMPOLINE_MAP_ADAPTER_CONTEXT.map_page]", stack_next)
        local_commit = self.mapper.index(".map_local_committed:", local_map)
        local_ledger = self.mapper.index("call ap_trampoline_resources_register_map_page", local_commit)
        local_next = self.mapper.index("jmp .map_local_loop", local_ledger)
        self.assertLess(local_map, local_commit)
        self.assertLess(local_commit, local_ledger)
        self.assertLess(local_ledger, local_next)

    def test_every_definite_commit_is_independently_verified_before_ledger(self):
        self.assertEqual(
            self.mapper.count("call qword [rbx + AP_TRAMPOLINE_MAP_ADAPTER_CONTEXT.verify_page]"),
            5,
        )
        stack_commit = self.mapper.index(".map_stack_committed:")
        stack_verify = self.mapper.index(
            "call qword [rbx + AP_TRAMPOLINE_MAP_ADAPTER_CONTEXT.verify_page]", stack_commit
        )
        stack_ledger = self.mapper.index("call ap_trampoline_resources_register_map_page", stack_verify)
        self.assertLess(stack_commit, stack_verify)
        self.assertLess(stack_verify, stack_ledger)
        self.assertIn("cmp eax, AP_TRAMPOLINE_MAP_ADAPTER_VERIFY_PRESENT", self.mapper[stack_verify:stack_ledger])
        self.assertIn("jne .map_uncertain", self.mapper[stack_verify:stack_ledger])

        local_commit = self.mapper.index(".map_local_committed:")
        local_verify = self.mapper.index(
            "call qword [rbx + AP_TRAMPOLINE_MAP_ADAPTER_CONTEXT.verify_page]", local_commit
        )
        local_ledger = self.mapper.index("call ap_trampoline_resources_register_map_page", local_verify)
        self.assertLess(local_commit, local_verify)
        self.assertLess(local_verify, local_ledger)
        self.assertIn("cmp eax, AP_TRAMPOLINE_MAP_ADAPTER_VERIFY_PRESENT", self.mapper[local_verify:local_ledger])
        self.assertIn("jne .map_uncertain", self.mapper[local_verify:local_ledger])

    def test_runtime_ledger_helper_registers_exactly_one_page(self):
        helper = self.source.split("ap_trampoline_resources_register_map_page:", 1)[1].split(
            "; Roll back only mappings", 1)[0]
        self.assertIn("PAGING_SPACE_MAP_REQUEST.page_count], 1", helper)
        self.assertIn("PAGING_SPACE_MAP_REQUEST.virtual_base", helper)
        self.assertIn("PAGING_SPACE_MAP_REQUEST.physical_base", helper)
        self.assertIn("PAGING_SPACE_MAP_REQUEST.owner_id", helper)
        self.assertIn("call paging_space_register_verified", helper)

    def test_mapper_restores_the_full_recovery_local_stack_frame(self):
        entry = self.mapper.index("ap_trampoline_resources_map_entry:")
        allocation = self.mapper.index("sub rsp, 264", entry)
        epilogue = self.mapper.index(".map_return:", allocation)
        restoration = self.mapper.index("add rsp, 264", epilogue)
        first_pop = self.mapper.index("pop r15", restoration)
        self.assertLess(allocation, epilogue)
        self.assertLess(restoration, first_pop)
        self.assertNotIn("add rsp, 168", self.mapper[epilogue:first_pop])
        self.assertIn("lea rdi, [rsp + 208]", self.mapper[allocation:epilogue])
        self.assertIn("call paging_guard_reserve", self.mapper[allocation:epilogue])

    def test_capacity_limit_is_preserved_across_recovery_counter_math(self):
        capacity = self.mapper.split(".map_capacity:", 1)[1].split(
            ".map_recover_mapping_pending:", 1
        )[0]
        save = capacity.index("mov [rsp + 196], eax")
        ledger_math = capacity.index("mov rax, [r12 + AP_TRAMPOLINE_MAP_TRANSACTION.stack_ledgered_count]")
        compare = capacity.index("cmp r8d, dword [rsp + 196]")
        self.assertLess(save, ledger_math)
        self.assertLess(ledger_math, compare)
        self.assertNotIn("cmp r8d, eax", capacity)

    def test_capacity_and_ledger_validation_precede_first_page_commit(self):
        ledger_check = self.mapper.index("call paging_space_validate_ledger")
        capacity_check = self.mapper.index(".map_capacity:")
        first_callback = self.mapper.index("call qword [rbx + AP_TRAMPOLINE_MAP_ADAPTER_CONTEXT.map_page]")
        self.assertLess(ledger_check, capacity_check)
        self.assertLess(capacity_check, first_callback)
        self.assertIn("PAGING_SPACE_INFO.mapping_capacity", self.mapper)
        self.assertIn("PAGING_SPACE_INFO.mapping_count", self.mapper)
        self.assertIn("PAGING_SPACE_MAX_MAPPINGS", self.mapper)

    def test_existing_destination_is_conflict_and_never_adopted(self):
        self.assertIn("cmp eax, AP_TRAMPOLINE_MAP_ADAPTER_RESULT_EXISTING", self.mapper)
        conflict = self.mapper.split(".map_conflict:", 1)[1].split(".map_failed:", 1)[0]
        self.assertIn("AP_TRAMPOLINE_RESOURCE_STATUS_MAP_CONFLICT", conflict)
        self.assertIn("jmp .map_rollback", conflict)

    def test_uncertain_commit_retains_pending_journal_without_rollback(self):
        uncertain = self.mapper.split(".map_uncertain:", 1)[1].split(".map_ledger_failed:", 1)[0]
        self.assertIn("AP_TRAMPOLINE_MAP_TXN_STATE_MAPPING_RECOVERY", uncertain)
        self.assertIn("AP_TRAMPOLINE_RESOURCE_STATUS_MAP_UNCERTAIN", uncertain)
        self.assertNotIn("map_rollback_internal", uncertain)
        self.assertNotIn("pending_virtual_address], 0", uncertain)

    def test_ledger_failure_is_distinct_and_preserves_pending_page(self):
        failure = self.mapper.split(".map_ledger_failed:", 1)[1].split(".map_conflict:", 1)[0]
        self.assertIn("AP_TRAMPOLINE_MAP_TXN_STATE_COMMITTED_UNLEDGERED", failure)
        self.assertIn("AP_TRAMPOLINE_MAP_TXN_STATE_LEDGER_PARTIAL", failure)
        self.assertIn("AP_TRAMPOLINE_RESOURCE_STATUS_LEDGER", failure)
        self.assertNotIn("pending_virtual_address], 0", failure)
        self.assertNotIn("paging_space_unmap_page", failure)

    def test_rollback_unmaps_cpu_local_then_stack_in_reverse_page_order(self):
        local = self.rollback.index(".rollback_local:")
        stack = self.rollback.index(".rollback_stack:")
        self.assertLess(local, stack)
        self.assertEqual(self.rollback.count("call paging_space_unmap_page"), 2)
        self.assertIn("dec qword [rbx + AP_TRAMPOLINE_MAP_TRANSACTION.cpu_local_mapped_count]", self.rollback)
        self.assertIn("dec qword [rbx + AP_TRAMPOLINE_MAP_TRANSACTION.stack_mapped_count]", self.rollback)
        self.assertIn("AP_TRAMPOLINE_MAP_TXN_STATE_ROLLBACK_REQUIRED", self.rollback)

    def test_preflight_rejects_control_storage_aliases_and_wrong_target_root(self):
        self.assertGreaterEqual(self.mapper.count("MAP_REQUIRE_DISJOINT "), 30)
        self.assertIn("PAGING_SPACE_INFO.mappings_pointer", self.mapper)
        self.assertIn("PAGING_SPACE_INFO.mapping_capacity", self.mapper)
        self.assertIn("AP_TRAMPOLINE_REQUEST.root_physical", self.mapper)
        self.assertIn("PAGING_INFO.root_physical", self.mapper)

    def test_late_address_overflow_rolls_back_already_registered_pages(self):
        late = self.mapper.split(".map_invalid_after_journal:", 1)[1].split(".map_lock:", 1)[0]
        self.assertIn("mov dword [rsp + 136], AP_TRAMPOLINE_RESOURCE_STATUS_INVALID", late)
        self.assertIn("jmp .map_rollback", late)

    def test_mapper_does_not_activate_roots_or_start_processors(self):
        forbidden = ("wrmsr", "invlpg", "mov cr0", "mov cr3", "mov cr4",
                     "APIC_ICR_INIT_ASSERT", "APIC_ICR_STARTUP_BASE")
        lowered = self.source.lower()
        for token in forbidden:
            self.assertNotIn(token.lower(), lowered)


class LedgerCapacityTests(unittest.TestCase):
    def test_page_aligned_maximum_ap_uses_twenty_ledger_records(self):
        # 64 KiB stack (16 pages) plus page-aligned 16 KiB local extent (4 pages).
        self.assertEqual(required_ledger_records([16, 4]), 20)

    def test_unaligned_maximum_cpu_local_extent_uses_five_pages(self):
        # A 16-KiB object beginning mid-page spans five backing pages.
        self.assertEqual(required_ledger_records([16, 5]), 21)

    def test_twelve_worst_case_maximum_aps_fit_fixed_ledger(self):
        self.assertTrue(ledger_capacity_sufficient([21] * 12, 256))

    def test_thirteen_worst_case_maximum_aps_exceed_fixed_ledger(self):
        self.assertFalse(ledger_capacity_sufficient([21] * 13, 256))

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
        self.assertTrue(ledger_capacity_sufficient([16, 5], 256, 235))
        self.assertFalse(ledger_capacity_sufficient([16, 5], 256, 236))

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
