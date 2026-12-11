# AP resource lifecycle coordinator — Milestone 89

## Scope

Milestone 89 adds a durable coordinator for the lifetime of one AP's stack,
CPU-local pages, guard reservation, and inactive address-space root. It does
not enable AP startup or activate the target CR3. The coordinator is a small
state machine; a caller-supplied callback adapts each phase to the existing
resource, mapping, initialization, root-set, unmap, and allocator APIs.

The callback adapter is intentionally explicit rather than an implicit global
singleton. Its opaque `cookie` points to a caller-owned operation bundle with
the mapping adapter context, validation context, initialization context,
unmap context, root-retirement/finalization contexts, allocator metadata, and
any authoritative AP launch-state record. The bundle must remain valid and
stable for the complete lifecycle.

## Creation sequence

The coordinator advances one durable phase per call to
`ap_trampoline_resources_lifecycle_step`:

| Phase | Required operation | Completion condition |
|---|---|---|
| `ALLOCATE` | `ap_trampoline_resources_allocate` | Resource record is READY and exact stack/local page counts and physical bases are present. |
| `MAP` | `ap_trampoline_resources_map` or the matching map/ledger/rollback recovery entry point | Mapping journal is LEDGERED, both extent counters are complete, and no pending tuple remains. This mapper reserves the stack guard before its first PTE commit. |
| `BIND` | `ap_trampoline_resources_bind` | Full root, owner, permissions, cache-policy, and virtual-to-physical proof succeeds. |
| `INITIALIZE` | `ap_trampoline_resources_initialize` | Every active-root writable-WB alias is proved and both complete resource extents are zero-initialized. |
| `READY` | No callback | Terminal creation state; teardown may now be requested. |

The coordinator's preflight derives the stack page count from the configured
stack size and derives the CPU-local page count including its virtual start
offset. It validates 48-/57-bit canonical bounds, the request/root physical
identity, PCID-0 inactive/unsealed space, generation and record identity, and
pairwise non-overlap among the journal, resource record, request, mapping
journal, and paging-space record.

`MAP` may be retried while the mapping transaction is EMPTY, PREPARED, mapping,
recovery, committed-but-unledgered, partially ledgered, or already fully
LEDGERED. The callback must choose the corresponding existing map/recovery
API. A `ROLLBACK_REQUIRED` journal is not a resumable creation phase: mapping
rollback must be reconciled separately before the coordinator can continue.
The coordinator will not advance to BIND until the mapping transaction is
fully LEDGERED. A partial map must never be treated as success.

## Teardown sequence

`ap_trampoline_resources_lifecycle_begin_teardown` is accepted only from READY
with the full creation completion bitmap, a READY resource record, a fully
LEDGERED mapping transaction, and a context asserting `AP_QUIESCED`. That bit
is only a caller assertion. The `RETIRE_ROOT` callback must independently
consult the authoritative AP launch record and prove that the AP never started
using this target root. The root-set retirement API also requires the root to
remain inactive and never activated; this coordinator is not a live-AP hot-
remove implementation.

Teardown then advances in reverse acquisition order:

1. `RETIRE_ROOT` — call `paging_root_set_retire_inactive` after the launch
   manager confirms the AP never used the root.
2. `UNMAP_CPU_LOCAL` — call the one-page unmap backend for each CPU-local page
   in descending page-index order.
3. `UNMAP_STACK` — unmap stack pages in descending page-index order.
4. `FINALIZE_ROOT` — drain any remaining root-owned mappings, then call
   `paging_root_set_finalize_retired`. It must prove the mapping ledger empty,
   all root entries empty, and SMP reclamation quiescence; it removes the
   root-scoped guard reservation as part of finalization.
5. `RELEASE_CPU_LOCAL` — return the complete CPU-local physical extent to the
   allocator.
6. `RELEASE_STACK` — return the stack extent last. The record is marked
   RELEASED only after both releases are confirmed.

The coordinator's page cursor is persistent and decrements only after a
successful/ALREADY callback outcome. Every unmap callback must return ALREADY
only when both the exact PTE and its matching mapping-ledger row are absent.
PTE/ledger disagreement is corruption and must not be repaired by guessing.

`FINALIZE_ROOT` can return RETRY while a root-owned mapping remains; its
callback may resume the root-drain plan on the next invocation. It can return
DONE/ALREADY only after the root-set finalizer has marked the space DESTROYED
and the mapping count is zero. Physical AP pages are never released before
that condition.

## Callback ABI and retry contract

`AP_TRAMPOLINE_RESOURCE_LIFECYCLE` is a fixed 128-byte journal. Its 24-byte
`AP_TRAMPOLINE_RESOURCE_LIFECYCLE_CONTEXT` contains the callback address, an
opaque cookie, and context flags. The callback is invoked with the System V
AMD64 ABI:

- `RDI`: lifecycle journal
- `RSI`: lifecycle context
- `EDX`: current operation/state
- `RCX`: page index (zero for non-page operations)
- `R8`: opaque cookie
- `EAX`: callback outcome; `EDX` returns an optional implementation error

The callback must not modify the coordinator journal or callback context. It
may modify only the operation-specific resource, map, paging-space, guard, and
allocator state. The coordinator snapshots and verifies its persistent fields
around every callback.

| Outcome | Meaning | Coordinator behavior |
|---|---|---|
| DONE | Operation completed and exact postcondition independently verified. | Advance phase/cursor and generation. |
| ALREADY | Exact postcondition already exists; no duplicate side effect needed. | Advance phase/cursor and generation. |
| RETRY | No ambiguous side effect; retry is safe. | Preserve operation, index, and generation. |
| UNCERTAIN | A side effect may have committed but its outcome is not yet known. | Preserve operation, index, and generation; callback must reconcile before retry. |
| FATAL | Corruption, ownership conflict, or unrecoverable contract violation. | Mark the lifecycle FAILED; no automatic reclamation follows. |

ALREADY is proof-based. For allocation it requires exact owner extents; for
mapping it requires the exact mapped and ledgered page set; for unmapping it
requires both PTE and ledger absence; for root finalization it requires the
DESTROYED root state; and for physical release it requires the entire extent
free with no owner overlap. The page allocator release operation itself is
not assumed to be idempotent: the adapter must inspect the complete owner and
free-range ledgers before deciding between ALREADY and a new release call.

The `AP_QUIESCED` flag is rechecked on every teardown step, but it is not a
hardware observation. The callback must keep revalidating the authoritative
launch state, and the root-set retirement/finalization routines remain the
independent page-table and SMP reclamation gates.

## ABI and integration boundary

The lifecycle journal is 128 bytes and the callback context is 24 bytes. The
96-byte resource record, 128-byte AP request/validation structures, 136-byte
mapping transaction, 40-byte mapping adapter, and 56-/64-byte guard request/
registry row are unchanged. The new `AP_TRAMPOLINE_RESOURCE_STATE_RELEASED`
value is additive.

This milestone supplies the runtime coordinator and its operation contract,
not a default concrete callback dispatcher. A caller still has to supply the
cookie bundle and callback that invoke each low-level API with its specific
contexts and lock requirements. Allocation, mapping recovery, binding,
initialization, guard handling, unmapping, root retirement/finalization, and
physical release remain individually callable APIs.

The coordinator is not called by startup. AP startup, INIT/SIPI delivery,
CR3 activation, TLB invalidation, AP-side execution, and multicore operation
remain disabled. Native NASM assembly/link, QEMU/OVMF boot, and hardware
validation are required before runtime claims can extend beyond host reference
and source-contract validation.
