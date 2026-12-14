# Exclusive MMIO Resource Registry

## Milestone 65 — ownership claims, release, and generation validation

The MMIO registry is a bounded ownership ledger for physical device-memory
intervals. It does not map physical addresses, create virtual aliases, inspect
or program PCI configuration space, modify PAT/MTRRs, or change paging state.
It is linked into both kernel outputs and initialized during startup only
after the sealed root inventory is available. Startup uses it for the
conditional xAPIC LAPIC claim and mapping authorization; the registry itself
does not create the PTE.

## ABI and storage

`MMIO_REGISTRY_INFO` is a 40-byte, 8-byte-aligned header. The caller supplies a
separate 8-byte-aligned array of 1–64 `MMIO_REGISTRY_ENTRY` records (48 bytes
each). `mmio_registry_init` validates pointer arithmetic and disjoint storage,
clears both regions, starts the generation sequence at one, and publishes the
READY flag last. Initialization must occur before the registry is shared with
other execution contexts. The header, entry array, and handle tokens must reside in resident, writable,
normal write-back RAM and remain valid for their required lifetimes. The storage must remain resident and writable for the
registry lifetime.

A `MMIO_REGISTRY_HANDLE` is a 24-byte token containing a slot, generation,
and nonzero owner key. Callers must retain the returned token and pass that
same token to release. It is not a physical address or a capability to access
MMIO directly.

## Operations

- `mmio_registry_claim` accepts only nonzero, page-aligned, non-wrapping
  half-open physical intervals and resource kinds defined in
  `include/mmio_registry.inc`.
- Every claim is serialized by an atomic compare-exchange spin lock. The full
  ledger is revalidated while locked before a new claim is considered.
- Any intersection with an existing claim is rejected, including claims by
  the same owner. Adjacent half-open intervals are permitted.
- A successful claim publishes its record and a monotonically increasing
  64-bit generation while locked. Generation zero and wraparound are refused.
- `mmio_registry_release` requires a matching slot, generation, and owner.
  It clears the record and caller's handle before returning success. Replayed,
  copied-old, forged, or already-released tokens are rejected as stale.
- `mmio_registry_validate` checks the active count, every record's fields,
  unique generations, and pairwise interval exclusivity under the same lock.

## Preconditions and limits

The registry is generic bookkeeping. It does not independently prove that a
physical range is device MMIO, lies within `MAXPHYADDR`, is covered by an MCFG
allocation, is UC under live PAT/MTRR state, or is free of firmware/host-bridge
conflicts. An ECAM caller must complete the preceding CPU-width, UC-policy,
and UEFI resource-ownership preflights before requesting a claim. It must also
prevent any page-table alias with a conflicting memory type. Claiming a range by itself does not install a mapping or authorize
dereferencing. The xAPIC startup path performs a separate guarded PTE commit
only after the exact handle and live UC policy have been revalidated.

The lock is suitable for short bounded ledger operations; this milestone does
not establish interrupt-context reentrancy or a scheduler-wide lock-order
policy. The registry must not be used from an interrupt handler until those
runtime rules are designed and tested.

## Mapping authorization (Milestone 68)

`mmio_registry_authorize_mapping` is called by `paging_mapping_policy_validate`
from both PTE publication backends. The caller must already hold
`paging_global_mutation_lock` with IF=0. The routine takes the registry's inner
lock, validates the complete ledger, and checks the complete physical half-open
leaf interval.

- A mapping with a resource handle must exactly match a live slot/generation/
  owner token, be wholly contained in that resource, and not intersect any
  other active claim. The caller then verifies supervisor/NX/PAT[3] and runs
  `cache_policy_range_is_uc` across the whole leaf.
- A mapping without a handle may not intersect any active resource claim. The
  caller supplies `CACHE_POLICY_INFO` and runs `cache_policy_range_is_wb` across
  the whole leaf before publication.
- The only no-handle UC exception is the inherited GOP framebuffer accepted by
  `paging_mapping_policy_validate` only when the exact boot-map validator,
  owner ID, target cookie, and WRITE|NX|PWT|PCD flags match. It is also checked
  by the live UC range verifier. General device mappings never use this path.

Claim/release require the same outer lock before acquiring the inner lock, so
registry mutation cannot race the map decision and PTE publication. The lock
scheme is BSP-only and not approved for interrupt-handler use or SMP/AP
operation. Startup uses only initialization, the conditional LAPIC claim, and
the exact mapping-authorization check; generic resource release and ECAM/device
authorization remain unused.

## Validation

`tools/test_mmio_registry.py` supplies an independent reference state machine
and source-contract checks for conflict detection, adjacency, capacity,
release/replay behavior, slot reuse, unique generations, malformed ledgers,
wrap refusal, lock wiring, build integration, and xAPIC-only startup use. These
Python tests do not execute the NASM implementation. NASM assembly/link and
QEMU/OVMF execution remain required native gates.
