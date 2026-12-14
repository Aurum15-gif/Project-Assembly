# Global Page-Table Alias Guard

## Milestone 67 — exhaustive alias scan under one mutation lock

`paging_alias_guard_callback` implements the BEGIN/END callback consumed by
`pcie_ecam_authorize_resource`. BEGIN accepts a page-aligned physical interval,
a cache-policy snapshot, and a caller-supplied sealed root inventory. It
requires IF=0, checks the active paging snapshot and live CR0/IA32_PAT state,
acquires `paging_global_mutation_lock`, and scans every root before returning
`EAX=1` with the lock held. END validates the exact interval, cache/context
pointers, root-set pointer, and generation before releasing the lock.

## Root inventory contract

The caller supplies `PAGING_ROOT_SET_INFO` and up to 64
`PAGING_ROOT_DESCRIPTOR` records. The root-set flags must be exactly
`READY|COMPLETE|SEALED`, the count must be nonzero and no larger than capacity,
and the generation must be nonzero. Exactly one descriptor must be ACTIVE and
marked FIRMWARE_COVERED; every other descriptor must be VALID|INACTIVE. The
active descriptor must identify the live CR3 root. Each root descriptor also
supplies:

- a validated `PAGING_INFO` snapshot;
- a stable, read-only table-page resolver;
- a page-table ownership validator that proves `PAGE_OWNER_PAGE_TABLE`;
- opaque cookies for both callbacks.

The root set is a closed-world assertion made by the caller. This milestone
does **not** implement the address-space lifecycle manager that constructs,
maintains, and seals that inventory. A caller must not set COMPLETE or SEALED
unless it can prove that every live and inactive root is included. The active
root must include all inherited firmware mappings. Missing roots invalidate
the safety claim.

## Scan behavior

The scanner first requires CR4.PAE and EFER.LMA in every root snapshot, verifies
that CR4.LA57 matches four- versus five-level depth, and requires the EFER.NXE
bit to agree with `PAGING_FLAG_NXE`. The live CR0/CR4/EFER values must match
each descriptor snapshot. The scanner then recursively visits every present
page-table entry in four- or five-level trees. It checks 4-KiB PTEs, 2-MiB PDE leaves, and supported 1-GiB
PDPT leaves; validates MAXPHYADDR, leaf alignment, NX/NXE consistency, table
ownership, resolver aliases, and ancestor cycles; and compares every mapped
physical half-open interval with the requested ECAM interval. Adjacent physical
ranges are not considered aliases. A bounded visit budget makes the operation
fail closed if a tree exceeds the configured scan limit.

Firmware identity aliases (M183): the active FIRMWARE_COVERED root identity-maps
all low physical memory, including MMIO such as the xAPIC page at 0xFEE00000.
For that root only, and only when `cache_policy_range_is_mtrr_uc` proves that
every byte of the target interval has effective MTRR type UC, the scan still
walks and validates the whole tree but does not treat overlaps with the target
as aliases. MTRR UC forces UC for every PAT type, so no cached alias can exist,
and the firmware root is retired at the kernel-root handoff. Kernel-covered and
inactive roots remain strict.

Cycle detection tracks only the active ancestor path. Legitimate shared
subtrees reached through different sibling prefixes are allowed and scanned
again, because each path can represent a separate virtual alias.

## Writer serialization

`paging_global_mutation_lock` is exported by the guard module. The existing
4-KiB commit, full commit, and one-page unmap backends now reject any context
whose serialization-lock pointer is not exactly this global lock. Their
existing compare-exchange acquisition therefore serializes those page-table
writes against a held alias-guard transaction. As of Milestone 68, both PTE
publication backends also consult the MMIO registry and validate the complete
leaf's effective cache type before publishing a leaf or parent link. BEGIN
holds the same lock over the complete root scan and the MMIO registry claim
performed by the ECAM authorization caller; END releases it after the claim
attempt.

All future page-table mutators and address-space-root lifecycle changes must
also obey this lock. Resolver/owner callbacks must be bounded, non-reentrant,
and must not mutate page tables or attempt to acquire this lock. The caller
must enter with interrupts disabled. The primitive is BSP-only in the current
project; SMP activation and AP-side lock/recovery policy are not implemented.

## Limits and safety boundary

This is a source implementation and host reference model, not an assembled or
executed kernel feature. NASM assembly/link and QEMU/OVMF execution remain
required. No root inventory is currently populated or sealed by startup, and
startup does not call the guard or the ECAM authorization transaction.

The mapping backends are serialized by the global lock and both current PTE
publication paths now consult the MMIO registry and live cache-policy verifier.
The single-page and full-commit backends reject any new mapping that overlaps a
registered resource without its exact handle, and ordinary mappings must prove
effective WB. The sole no-handle UC exception is the explicitly validated GOP
framebuffer boot-map path. The root inventory is still not constructed by
startup, and the design remains BSP-only; it is therefore not yet an
end-to-end runtime prohibition on every future mapping or root-lifecycle
mutation. ECAM mapping, PCI configuration access, and device MMIO remain
disabled.
