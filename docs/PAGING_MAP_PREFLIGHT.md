# 4-KiB / 2-MiB page-map preflight — Milestones 23 and 30

## Scope

The planner supports read-only preflight for future 4-KiB PTE and 2-MiB PDE
mapping transactions. It does **not** install or modify a mapping. The planner inspects
the active hierarchy, validates the target-page policy through a mandatory
callback, and emits a bounded plan describing the leaf entry and the first
missing intermediate-table level.

The planner is intentionally separate from the commit backend. The
existing UEFI identity resolver provides read-only aliases and does not prove
that a table page can safely be written. The planner itself never allocates
intermediate page-table pages, writes paging structures, changes CR0/CR3/CR4/
EFER, executes `INVLPG`, or registers a writable page-access window.

## Request policy

`paging_plan_map` (also exported under the compatibility name
`paging_plan_map_4k`) accepts one 4-KiB mapping by default. Setting
`PAGING_MAP_FLAG_LARGE_2M` requests a 2-MiB PDE leaf and requires both virtual
and physical bases to be 2-MiB aligned. The target-validation callback must
validate the complete 2-MiB physical extent, not just its first 4-KiB page.
The permission flags are:

- `PAGING_MAP_FLAG_WRITE`: request a writable leaf.
- `PAGING_MAP_FLAG_USER`: request a user-accessible leaf.
- `PAGING_MAP_FLAG_NX`: request a non-executable leaf; requires captured EFER.NXE.
- `PAGING_MAP_FLAG_LARGE_2M`: request a 2-MiB PDE leaf (size, not permission).

The planner always creates a present leaf in its output; 2-MiB leaves set the
PDE PS bit. It does not expose
PWT, PCD, PAT, Global, protection-key, or software bits. Effective cache type
is not inferred from a UEFI descriptor's WB capability bit. A target validator
must independently establish that the requested page is owned by the supplied
owner ID, is an eligible RAM page, and is suitable for the caller's effective
cache/mapping policy.

Before consulting the target-page callback, the planner checks the complete
requested 4-KiB or 2-MiB virtual interval against the root-scoped AP stack guard
registry. Any overlap is rejected. A busy or corrupt guard registry also fails
closed. Full-commit backends rerun the planner while holding the global page-
table mutation lock, which serializes a mapping commit against guard
reservation and release. See `docs/AP_STACK_GUARD.md`.

The planner refuses to overwrite a present leaf, refuses nonzero non-present
slots (which may contain software state), refuses to demote a present 4-KiB PT
subtree into a 2-MiB leaf, and refuses to demote a 2-MiB or 1-GiB ancestor. A
present 1-GiB leaf is never split to satisfy a 2-MiB request. It never widens permissions on an existing ancestor. For example, a writable request fails if any existing ancestor is read-only; a user request
fails if an existing ancestor is supervisor-only; an executable request fails
if an existing ancestor has NX set.

## Callback contracts

`PAGING_EDIT_CONTEXT` (56 bytes) supplies:

- `paging_info`: a validated `PAGING_INFO` snapshot.
- `table_resolver`: the existing read-only table-page resolver. It accepts a
  physical page base and resolver cookie, and returns a stable, aligned,
  canonical alias for the complete readable 4-KiB page, or zero.
- `target_validator`: a mandatory policy callback with
  `RDI=physical page`, `RSI=owner ID`, `RDX=map flags`, and
  `RCX=target cookie`. It returns exactly `EAX=1` only when the target is
  allocator-owned by that owner and eligible for the requested mapping.
- `target_owner_id`: nonzero owner tag passed to the validator.
- `flags`: must equal `PAGING_EDIT_CONTEXT_VALID`; `reserved` must be zero.

For a `PAGING_MAP_FLAG_LARGE_2M` request, the target validator must prove
ownership and eligibility of every page in the full aligned 2-MiB range. The
planner trusts these callback contracts but validates their presence and
the returned table alias. The UEFI bootstrap resolver is read-only and can be
used for preflight reads; it must not be reused as a writable alias provider.

## Output plan

`PAGING_EDIT_PLAN` is 112 bytes and contains the virtual/physical base, the
proposed leaf entry, the physical address of the current parent table, all
root-to-PT indices (the full array remains ABI-stable even for a 2-MiB leaf,
which uses the level-2 index), paging depth, first missing level,
requested permissions, target owner, status flags,
and snapshots of `root_physical` and raw CR3.

`PAGING_PLAN_FLAG_VALID` marks a successful preflight. If
`PAGING_PLAN_FLAG_MISSING` is also set, `missing_level` identifies the first
absent parent entry. For a 4-KiB PTE, the number of missing table pages is
`missing_level - 1`; zero means the PT already exists. For a 2-MiB PDE, the
number is `missing_level - 2`; `missing_level=2` means the PD already exists
and the full commit path writes that PDE without allocating another table. The
full index array is populated even when the path is absent high in the hierarchy.

The snapshots are not a lock. Before a future commit, the backend must
revalidate CR3 including PCID/control bits, paging mode, every traversed parent
entry, owner/allocator generation, and target-page eligibility. It must obtain
verified writable aliases for every table page, allocate and zero intermediate
tables, serialize against other page-table changes, and implement correct TLB
invalidation. A mapping plan may become stale immediately after it is returned.

## Implementation and validation boundary

The assembly planner walks the existing four- or five-level hierarchy using
the trusted read-only resolver. It validates canonicality, leaf-size alignment (4 KiB or 2 MiB),
MAXPHYADDR, NXE, reserved entry bits, page-table aliases covering an entire
canonical 4-KiB page, parent permissions, and non-present-slot cleanliness.
It accepts only absent paths or empty leaf slots. It does not modify the page
tables, allocator, page-access registry, control registers, or TLB state.

`tools/test_paging_edit.py` is a Python reference model covering four-/five-
level index selection, 4-KiB/2-MiB leaf construction, missing-table depth,
target-owner validation, existing mapping conflicts, huge-page rejection, ancestor permission restrictions,
nonzero non-present slots, canonicality, address width, alignment, NXE, and
resolver failures. The reference model and source checks do not execute NASM.
NASM is unavailable in the current workspace, so assembly and link validation
remain outstanding. QEMU/OVMF and physical-hardware tests have not been run.
The planner is not called during startup and does not make page zeroing or
writable mapping available.


## Follow-on commit stage

Milestone 24 adds `paging_commit_map_4k`, a deliberately limited backend for
one empty leaf slot in an existing kernel-owned inactive page-table tree. It
reruns and compares the complete plan under a shared lock, checks the live
active CR0/CR3/CR4/EFER snapshot, validates exclusive ownership of the target
root and parent PT page, and verifies a writable supervisor alias through the
active root before one 64-bit store. It rejects missing intermediate tables
and any attempt to edit the active root. It does not allocate tables, activate
the root, or invalidate the TLB. See `docs/PAGING_COMMIT.md` for the separate
commit ABI and trust boundaries.
