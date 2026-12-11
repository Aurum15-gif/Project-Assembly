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
storage before appending a generation-tracked descriptor. Removal is inactive-
only, refuses the current CR3 root even if a descriptor is corrupted, compacts
the array, clears the vacated slot, and advances the generation. A caller must
first freeze/detach an inactive root and must not free its tables, `PAGING_INFO`,
or callback context until unregistration succeeds. The API is implemented, but
a complete root-destruction executor is not yet wired to call it; no table-page
reclamation is authorized until that lifecycle integration exists.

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
coverage for strict UEFI table-page ownership, root registration/removal,
MAXPHYADDR and CR3 checks, architectural-mode consistency, storage overlap,
generation/capacity exhaustion, startup ordering, alias-guard sealing, and
build/teardown integration. These tests do not execute NASM machine code.
Native assembly/link and QEMU/OVMF boot remain required before relying on this
code on real hardware.
