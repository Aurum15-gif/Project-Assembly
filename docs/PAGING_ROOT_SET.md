# Sealed Page-Table Root Inventory

## Purpose and boundary

The root inventory is the closed-world list used by the page-table alias guard.
It tracks the currently active firmware-inherited CR3 root and every additional
inactive address space that has passed the address-space build seal. A root
record contains its `PAGING_INFO`, page-table resolver and cookie, table-owner
validator and cookie, and lifecycle flags.

The inventory does not activate a root, allocate page tables, publish mappings,
or authorize device access. `paging_root_set_init_active` records the inherited
root only. Startup then performs alias-guard operation 3, which walks every
present page-table structure before it changes the root-set flags from READY to
COMPLETE|SEALED. The empty MMIO registry is initialized only after that scan
succeeds.

## Initial firmware root

Initialization is one-shot and requires an initially zeroed root-set header
and descriptor array. It accepts only the audited UEFI identity resolver and
the matching page-table owner validator. A table page is accepted only when a
complete, non-truncated saved UEFI memory map identifies exactly one descriptor
that contains the whole 4-KiB page and that descriptor is `EFI_LOADER_DATA` or
`EFI_BOOT_SERVICES_DATA`, marked reserved, and reports WB without restrictive,
runtime, ISA, or hot-plug attributes. Conventional RAM, MMIO, ACPI, runtime,
ambiguous, split, or overlapping ownership is rejected.

The initial firmware root is pinned to descriptor slot zero; the validator rejects any attempt to move it. Every unused descriptor slot must remain entirely zero. The initial root descriptor is published as READY, not SEALED. The validate-
only alias-guard operation must scan the full tree (including ancestor-cycle,
resolver, ownership, page-size, MAXPHYADDR, and scan-budget checks) before the
root set becomes COMPLETE|SEALED. Startup initializes the empty MMIO registry
only after this operation succeeds. If any check fails, the root inventory and
MMIO registry remain unavailable; startup does not fall back to a weaker root
list.

## Inactive-root lifecycle

`address_space_build_seal` registers a fully built, verified inactive root
before setting its build record's SEALED bit. The root descriptor references
the same `PAGING_INFO`, resolver, and owner-validation context used during the
build. Those records and callbacks must remain resident, stable, and valid for
the full lifetime of the registered root.

`paging_root_set_register_inactive` and
`paging_root_set_unregister_inactive` require interrupts disabled and serialize
with the shared `paging_global_mutation_lock`. Registration validates the
sealed inventory, architectural-mode consistency, MAXPHYADDR, CR3/root
agreement, duplicate roots and metadata records, and non-overlapping record
storage before appending a generation-tracked descriptor. Ordinary inactive,
non-retiring removal refuses the current CR3 root even if a descriptor is
corrupted, compacts the array, clears the vacated slot, and advances the
generation. The newer retirement operation is intentionally different: once a
root is marked RETIRING, `paging_root_set_unregister_inactive` refuses it. A separate `paging_root_set_finalize_retired` gate is now available after the
caller has drained all mappings and detached/released all intermediate tables.
It requires an empty root page, an empty verified ledger, and a zero detached-
table release-failure counter. It releases the root page while the retiring
descriptor is still registered under the global mutation lock, then removes
the descriptor and marks the space metadata DESTROYED. Caller-owned metadata
must be released only after this call returns success. This is a finalization
gate, not an automatic recursive tree destroyer; see
`docs/PAGING_ROOT_DESTROY.md`.

### Inactive-root retirement and quarantine

`paging_root_set_retire_inactive` provides a one-way retirement transition for
an inactive, never-activated PCID-0 root. It requires IF=0, acquires the shared
`paging_global_mutation_lock`, validates the sealed inventory and full mapping
ledger, confirms the requested root matches the address-space records, checks
that the root is not the live CR3 root, and refuses generation exhaustion.
`PAGING_SPACE_INFO`, `PAGING_SPACE_CONTEXT`, and the target/active
`PAGING_INFO` records must be pairwise disjoint before any state is changed.
The context serialization-lock pointer must be exactly the shared global lock;
a private lock is not accepted.

On success, both the root descriptor and address-space record receive their
RETIRING bit and both generations advance while serialized. The descriptor
remains in the root inventory, so the alias guard continues scanning it. The
mapping policy refuses new PTE publication into that root, mapping-ledger
registration is refused, and activation sealing is refused. Existing mappings
may still be unmapped and their verified ledger rows removed. Retirement does
not itself clear mappings, unregister the root, reclaim table pages, release
owners, or free metadata.

A retiring descriptor cannot be removed by
`paging_root_set_unregister_inactive`. This intentional quarantine prevents a
root from disappearing from alias protection while its mappings or table
pages may still exist. The finalization API is stricter than ordinary
unregister: it requires an empty root, empty mapping ledger, no known table
release failures, and successful root-owner release while the descriptor is
still protected by the global lock. It does not drain mappings automatically.

Retirement is irreversible. Finalization is possible only after the entire
root has been emptied through independently verified unmap/teardown operations.
The finalization callback runs under the shared lock and is BSP-only; this does
not solve AP/SMP synchronization, interrupt reentrancy, or stuck-lock recovery.
The root-set currently requires exactly one active descriptor, which is the
firmware-inherited root. It does not yet implement activation/deactivation of
new roots, AP/SMP lifecycle synchronization, or recovery from a stuck global
lock. The lock and callbacks are BSP-only, non-reentrant, bounded operations;
they are not approved for interrupt-handler use.

## Alias scanning and MMIO

The full alias guard re-walks all registered roots during an ECAM authorization
transaction. The inventory generation, root array, count, capacity, descriptor
contents, and live CR3 identity are checked while the shared mutation lock is
held. Page-table writers and registry claim/release paths use that same lock so
a root cannot be added, removed, or mutated concurrently with the scan.

Root inventory initialization does not make an ECAM resource claim. The MMIO
registry starts empty, startup does not invoke `pcie_ecam_authorize_resource`,
and no ECAM/device mapping or PCI configuration access is enabled. A future
activation backend must update the active-root lifecycle in a separately
validated transaction before changing CR3.

## Validation

`tools/test_paging_root_set.py` provides reference-model and source-contract
coverage for strict UEFI table-page ownership, root registration/removal and
retirement, MAXPHYADDR and CR3 checks, architectural-mode consistency, caller
storage non-aliasing, generation/capacity exhaustion, startup ordering,
alias-guard sealing, and the retirement/map/unmap boundary. These tests do not execute NASM machine code.
Native assembly/link and QEMU/OVMF boot remain required before relying on this
code on real hardware.

Retired-root finalization is separately covered by
`tools/test_paging_root_destroy.py`, including the empty-root, release-failure,
metadata terminal-state, and callback ordering requirements. The test suite
still does not execute NASM machine code.
