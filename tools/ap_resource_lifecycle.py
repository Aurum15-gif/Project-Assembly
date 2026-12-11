#!/usr/bin/env python3
"""Reference model for the durable AP resource lifecycle coordinator.

The assembly coordinator delegates side effects to a bounded callback. This
model specifies its phase ordering, callback idempotence contract, retry rules,
and teardown postconditions. It does not execute NASM or hardware operations.
"""
from __future__ import annotations

from dataclasses import dataclass, field
from enum import Enum, IntEnum
from typing import Callable


class Phase(IntEnum):
    EMPTY = 0
    ALLOCATE = 1
    MAP = 2
    BIND = 3
    INITIALIZE = 4
    READY = 5
    RETIRE_ROOT = 6
    UNMAP_CPU_LOCAL = 7
    UNMAP_STACK = 8
    FINALIZE_ROOT = 9
    RELEASE_CPU_LOCAL = 10
    RELEASE_STACK = 11
    COMPLETE = 12
    FAILED = 0x80000000


class Outcome(IntEnum):
    DONE = 0
    ALREADY = 1
    RETRY = 2
    UNCERTAIN = 3
    FATAL = 4


class Status(str, Enum):
    OK = "ok"
    INVALID = "invalid"
    STATE = "state"
    CONTEXT = "context"
    RETRY = "retry"
    UNCERTAIN = "uncertain"
    FATAL = "fatal"
    GENERATION = "generation"


VALID = 1 << 0
TEARDOWN = 1 << 1
CONTEXT_VALID = 1 << 0
CONTEXT_AP_QUIESCED = 1 << 1
RESOURCE_READY = "ready"
RESOURCE_RELEASED = "released"
TXN_LEDGERED = "ledgered"

CREATE_MASKS = {
    Phase.ALLOCATE: 0x00,
    Phase.MAP: 0x01,
    Phase.BIND: 0x03,
    Phase.INITIALIZE: 0x07,
}
TEARDOWN_MASKS = {
    Phase.RETIRE_ROOT: 0x0F,
    Phase.UNMAP_CPU_LOCAL: 0x1F,
    Phase.UNMAP_STACK: 0x3F,
    Phase.FINALIZE_ROOT: 0x7F,
    Phase.RELEASE_CPU_LOCAL: 0xFF,
    Phase.RELEASE_STACK: 0x1FF,
}


@dataclass
class Environment:
    """State observed by the callback adapter, standing in for runtime APIs."""
    resource_state: str = "empty"
    transaction_state: str = "empty"
    stack_pages: int = 4
    cpu_local_pages: int = 2
    allocated: set[str] = field(default_factory=set)
    mapped_pages: set[tuple[str, int]] = field(default_factory=set)
    ledger_pages: set[tuple[str, int]] = field(default_factory=set)
    zeroed: bool = False
    guard_reserved: bool = False
    root_retiring: bool = False
    root_destroyed: bool = False
    table_mapping_count: int = 1
    released: set[str] = field(default_factory=set)
    ap_never_launched_or_quiesced: bool = True
    root_never_activated: bool = True

    def exact_postcondition(self, operation: Phase, index: int) -> bool:
        if operation == Phase.ALLOCATE:
            return (self.resource_state == RESOURCE_READY
                    and self.allocated == {"stack", "cpu_local"})
        if operation == Phase.MAP:
            expected = ({("stack", i) for i in range(self.stack_pages)}
                        | {("cpu_local", i) for i in range(self.cpu_local_pages)})
            return (self.transaction_state == TXN_LEDGERED
                    and self.guard_reserved
                    and self.mapped_pages == expected
                    and self.ledger_pages == expected)
        if operation == Phase.BIND:
            return self.resource_state == RESOURCE_READY and self.transaction_state == TXN_LEDGERED
        if operation == Phase.INITIALIZE:
            return self.zeroed and self.resource_state == RESOURCE_READY
        if operation == Phase.RETIRE_ROOT:
            return self.root_retiring and self.root_never_activated
        if operation == Phase.UNMAP_CPU_LOCAL:
            key = ("cpu_local", index)
            return key not in self.mapped_pages and key not in self.ledger_pages
        if operation == Phase.UNMAP_STACK:
            key = ("stack", index)
            return key not in self.mapped_pages and key not in self.ledger_pages
        if operation == Phase.FINALIZE_ROOT:
            return self.root_destroyed and self.table_mapping_count == 0 and not self.guard_reserved
        if operation == Phase.RELEASE_CPU_LOCAL:
            return "cpu_local" in self.released and "cpu_local" not in self.allocated
        if operation == Phase.RELEASE_STACK:
            return "stack" in self.released and "stack" not in self.allocated
        return False

    def apply(self, operation: Phase, index: int) -> bool:
        """Apply one operation once; return False when it was already applied."""
        if self.exact_postcondition(operation, index):
            return False
        if operation == Phase.ALLOCATE:
            self.allocated.update(("stack", "cpu_local"))
            self.resource_state = RESOURCE_READY
        elif operation == Phase.MAP:
            for kind, count in (("stack", self.stack_pages), ("cpu_local", self.cpu_local_pages)):
                for page_index in range(count):
                    self.mapped_pages.add((kind, page_index))
                    self.ledger_pages.add((kind, page_index))
            self.guard_reserved = True
            self.transaction_state = TXN_LEDGERED
        elif operation == Phase.BIND:
            if self.resource_state != RESOURCE_READY or self.transaction_state != TXN_LEDGERED:
                raise RuntimeError("bind requires ready resources and a complete mapping ledger")
        elif operation == Phase.INITIALIZE:
            if self.resource_state != RESOURCE_READY or self.transaction_state != TXN_LEDGERED:
                raise RuntimeError("initialize requires bound resources")
            self.zeroed = True
        elif operation == Phase.RETIRE_ROOT:
            if not self.ap_never_launched_or_quiesced:
                raise RuntimeError("AP launch state does not prove quiescence")
            self.root_retiring = True
        elif operation in (Phase.UNMAP_CPU_LOCAL, Phase.UNMAP_STACK):
            kind = "cpu_local" if operation == Phase.UNMAP_CPU_LOCAL else "stack"
            key = (kind, index)
            pte_present = key in self.mapped_pages
            ledger_present = key in self.ledger_pages
            if pte_present != ledger_present:
                raise RuntimeError("PTE and mapping-ledger state disagree")
            self.mapped_pages.discard(key)
            self.ledger_pages.discard(key)
        elif operation == Phase.FINALIZE_ROOT:
            if self.mapped_pages or self.ledger_pages:
                raise RuntimeError("root finalization before all resource mappings are gone")
            if not self.root_retiring:
                raise RuntimeError("root must be retired before finalization")
            self.root_destroyed = True
            self.table_mapping_count = 0
            self.guard_reserved = False
        elif operation == Phase.RELEASE_CPU_LOCAL:
            if not self.root_destroyed or self.mapped_pages or self.ledger_pages:
                raise RuntimeError("physical pages cannot be released while a root can reference them")
            self.allocated.discard("cpu_local")
            self.released.add("cpu_local")
        elif operation == Phase.RELEASE_STACK:
            if not self.root_destroyed or self.mapped_pages or self.ledger_pages:
                raise RuntimeError("physical pages cannot be released while a root can reference them")
            if "cpu_local" not in self.released:
                raise RuntimeError("release order must reverse allocation order")
            self.allocated.discard("stack")
            self.released.add("stack")
        else:
            raise RuntimeError(f"unsupported operation: {operation}")
        if not self.exact_postcondition(operation, index):
            raise RuntimeError(f"operation {operation.name} did not establish its postcondition")
        return True


@dataclass
class Journal:
    apic_id: int
    launch_generation: int
    root_physical: int
    stack_pages: int
    cpu_local_pages: int
    state: Phase = Phase.ALLOCATE
    flags: int = VALID
    last_status: int = 0
    last_error: int = 0
    pending_index: int = 0
    completed_mask: int = 0
    generation: int = 1
    cpu_local_unmap_index: int = field(init=False)
    stack_unmap_index: int = field(init=False)
    resource_state: str = "empty"

    def __post_init__(self) -> None:
        self.cpu_local_unmap_index = self.cpu_local_pages - 1
        self.stack_unmap_index = self.stack_pages - 1

    def expected_mask(self) -> int:
        if self.flags == VALID:
            return CREATE_MASKS.get(self.state, -1)
        if self.flags == (VALID | TEARDOWN):
            return TEARDOWN_MASKS.get(self.state, -1)
        return -1


Callback = Callable[[Journal, Phase, int], tuple[Outcome, int]]


class Lifecycle:
    """Single-operation durable lifecycle state machine."""

    def __init__(self, journal: Journal, env: Environment):
        self.journal = journal
        self.env = env

    @classmethod
    def begin(
        cls, *, apic_id: int, launch_generation: int, root_physical: int,
        stack_pages: int, cpu_local_pages: int, virtual_address_bits: int = 48,
        inactive: bool = True, root_never_activated: bool = True,
    ) -> tuple[Status, Lifecycle | None]:
        if (launch_generation <= 0 or root_physical <= 0 or root_physical % 4096
                or apic_id < 0 or not 1 <= stack_pages <= 16
                or not 1 <= cpu_local_pages <= 5 or virtual_address_bits not in (48, 57)):
            return Status.INVALID, None
        if not inactive or not root_never_activated:
            return Status.STATE, None
        journal = Journal(apic_id, launch_generation, root_physical, stack_pages, cpu_local_pages)
        env = Environment(stack_pages=stack_pages, cpu_local_pages=cpu_local_pages,
                          root_never_activated=root_never_activated)
        return Status.OK, cls(journal, env)

    def begin_teardown(self, *, context_flags: int) -> Status:
        j = self.journal
        if context_flags != (CONTEXT_VALID | CONTEXT_AP_QUIESCED):
            return Status.CONTEXT
        if (j.state != Phase.READY or j.flags != VALID or j.completed_mask != 0x0F
                or j.generation <= 0 or j.generation >= (1 << 64) - 64
                or self.env.resource_state != RESOURCE_READY
                or self.env.transaction_state != TXN_LEDGERED
                or not self.env.root_never_activated):
            return Status.STATE
        if not self.env.ap_never_launched_or_quiesced:
            return Status.STATE
        j.flags = VALID | TEARDOWN
        j.state = Phase.RETIRE_ROOT
        j.pending_index = 0
        j.generation += 1
        j.last_status = 0
        j.last_error = 0
        return Status.OK

    def _snapshot(self) -> tuple:
        j = self.journal
        return (j.state, j.flags, j.pending_index, j.completed_mask, j.generation,
                j.apic_id, j.launch_generation, j.root_physical,
                j.stack_pages, j.cpu_local_pages,
                j.cpu_local_unmap_index, j.stack_unmap_index,
                j.last_status, j.last_error, j.resource_state)

    def _advance(self, operation: Phase) -> None:
        j = self.journal
        j.generation += 1
        j.last_status = 0
        j.last_error = 0
        if operation == Phase.ALLOCATE:
            j.completed_mask |= 1 << 0
            j.state = Phase.MAP
        elif operation == Phase.MAP:
            j.completed_mask |= 1 << 1
            j.state = Phase.BIND
        elif operation == Phase.BIND:
            j.completed_mask |= 1 << 2
            j.state = Phase.INITIALIZE
        elif operation == Phase.INITIALIZE:
            j.completed_mask |= 1 << 3
            j.state = Phase.READY
            j.pending_index = 0
        elif operation == Phase.RETIRE_ROOT:
            j.completed_mask |= 1 << 4
            j.state = Phase.UNMAP_CPU_LOCAL
            j.cpu_local_unmap_index = j.cpu_local_pages - 1
            j.pending_index = j.cpu_local_unmap_index
        elif operation == Phase.UNMAP_CPU_LOCAL:
            if j.pending_index:
                j.cpu_local_unmap_index = j.pending_index - 1
                j.pending_index -= 1
            else:
                j.completed_mask |= 1 << 5
                j.state = Phase.UNMAP_STACK
                j.stack_unmap_index = j.stack_pages - 1
                j.pending_index = j.stack_unmap_index
        elif operation == Phase.UNMAP_STACK:
            if j.pending_index:
                j.stack_unmap_index = j.pending_index - 1
                j.pending_index -= 1
            else:
                j.completed_mask |= 1 << 6
                j.pending_index = 0
                j.state = Phase.FINALIZE_ROOT
        elif operation == Phase.FINALIZE_ROOT:
            j.completed_mask |= 1 << 7
            j.state = Phase.RELEASE_CPU_LOCAL
        elif operation == Phase.RELEASE_CPU_LOCAL:
            j.completed_mask |= 1 << 8
            j.state = Phase.RELEASE_STACK
        elif operation == Phase.RELEASE_STACK:
            j.completed_mask |= 1 << 9
            j.resource_state = RESOURCE_RELEASED
            j.state = Phase.COMPLETE
            j.pending_index = 0
        else:
            raise RuntimeError(f"no transition for {operation}")

    def step(self, *, context_flags: int, callback: Callback) -> Status:
        j = self.journal
        teardown_context = bool(j.flags & TEARDOWN)
        expected_context = CONTEXT_VALID | (CONTEXT_AP_QUIESCED if teardown_context else 0)
        if context_flags != expected_context or callback is None:
            return Status.CONTEXT
        if j.state in (Phase.EMPTY, Phase.READY, Phase.COMPLETE, Phase.FAILED):
            return Status.STATE
        if j.expected_mask() != j.completed_mask:
            return Status.STATE
        operation = j.state
        if operation in (Phase.UNMAP_CPU_LOCAL, Phase.UNMAP_STACK):
            if j.pending_index < 0:
                return Status.STATE
            if operation == Phase.UNMAP_CPU_LOCAL:
                if j.pending_index != j.cpu_local_unmap_index or j.pending_index >= j.cpu_local_pages:
                    return Status.STATE
            else:
                if j.pending_index != j.stack_unmap_index or j.pending_index >= j.stack_pages:
                    return Status.STATE
        elif j.pending_index != 0:
            return Status.STATE
        if j.generation <= 0 or j.generation >= (1 << 64) - 32:
            return Status.GENERATION

        snapshot = self._snapshot()
        try:
            outcome, error = callback(j, operation, j.pending_index)
        except Exception:
            outcome, error = Outcome.FATAL, 1
        if self._snapshot() != snapshot:
            outcome, error = Outcome.FATAL, 2
        if outcome == Outcome.RETRY:
            j.last_status, j.last_error = int(outcome), error
            return Status.RETRY
        if outcome == Outcome.UNCERTAIN:
            j.last_status, j.last_error = int(outcome), error
            return Status.UNCERTAIN
        if outcome == Outcome.FATAL:
            j.state = Phase.FAILED
            j.last_status, j.last_error = int(outcome), error
            return Status.FATAL
        if outcome not in (Outcome.DONE, Outcome.ALREADY) or not self.env.exact_postcondition(operation, j.pending_index):
            j.state = Phase.FAILED
            j.last_status, j.last_error = int(Outcome.FATAL), 3
            return Status.FATAL
        self._advance(operation)
        return Status.OK
