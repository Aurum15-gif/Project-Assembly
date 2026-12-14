# Transactional 4-KiB / 2-MiB page-table commit — Milestones 25 and 30

## Scope

`paging_commit_map_full` is the generic symbol;
`paging_commit_map_4k_full` remains an ABI-compatible alias for the generalized
inactive-root commit path. It commits either one 4-KiB PTE or one 2-MiB PDE.
For a 4-KiB leaf, it creates the missing PT hierarchy as before. For a 2-MiB
leaf, it stops at the PD: it may allocate up to three intermediate table pages
in a five-level tree, or allocate no table at all when the PD already exists.
A 2-MiB request always uses the full commit path, including the zero-allocation
case, and is never delegated to the 4-KiB leaf-store backend.

The target tree must be kernel-owned, exclusive, inactive, and not concurrently
modified except by writers using the same serialization lock. This API does not
activate CR3, alter a firmware-owned active hierarchy, unmap, demote huge pages,
or install writable aliases in the page-access registry.

The `paging_commit_map_4k_guarded` entry accepts a 4-KiB plan with either
`PAGING_PLAN_FLAG_VALID` (existing parent PT) or
`PAGING_PLAN_FLAG_VALID | PAGING_PLAN_FLAG_MISSING` (missing parent path).
Before dispatch, the wrapper itself requires IF=0, current lock ownership, and
an exact `paging_alias_guard_held_for_range` proof for the planned physical
page. It returns `PAGING_ERROR_COMMIT_LOCKED` if that proof is absent; it
cannot silently fall back to acquiring an ordinary unguarded transaction.
For the existing-parent case it dispatches to `paging_commit_map_4k`, which
retains a borrowed lock after success. The missing path uses this full backend's
allocator transaction and likewise retains the borrowed lock. Both guarded
success paths leave the lock for the caller's page-access registry rebuild,
manifest refresh, lifecycle-ledger publication, and exact guard END. The
ordinary entry still acquires and releases its own lock.

Startup uses this guarded interface only for the xAPIC LAPIC page. New table
pages are appended to the existing persistent `direct_map_table_cookie`
journal; successful allocations remain there for the complete access-registry
rebuild, and rollback continues to release pages in strict LIFO order.

## Allocation callback ABI

`PAGING_TABLE_ALLOC_CONTEXT` is 40 bytes:

| Field | Meaning |
|---|---|
| `allocate_page` | `RDI=PAGE_OWNER_PAGE_TABLE`, `RSI=cookie`; returns `EAX=1`, `RDX=physical page base` on success, or `EAX=0` with no allocation |
| `allocate_cookie` | Opaque allocator context |
| `release_page` | `RDI=physical page`, `RSI=PAGE_OWNER_PAGE_TABLE`, `RDX=cookie`; returns `EAX=1` only after exact release |
| `release_cookie` | Opaque release context |
| `flags` | Must equal `PAGING_TABLE_ALLOC_CONTEXT_VALID` |
| `reserved` | Must be zero |

A successful allocation must return one new, unique, 4-KiB-aligned page claimed
under `PAGE_OWNER_PAGE_TABLE`, inside the active CPU's physical-address width,
and eligible as normal WB page-table RAM. It must not return the target page,
root page, existing parent, or any page already returned by this transaction.
The allocation callback must be independently serialized with the physical
allocator and must not re-enter the paging commit backend. A failed callback
release leaves the page owned and unlinked; the backend reports
`PAGING_ERROR_COMMIT_ROLLBACK` rather than hiding a leak.

The base `PAGING_COMMIT_CONTEXT` remains responsible for root/parent/page owner
validation, writable-alias resolution, and per-tree page-table serialization.
Its owner callback must recognize each new page as an exclusive, unlinked
`PAGE_OWNER_PAGE_TABLE` allocation.

## Transaction sequence

1. Validate the base context, allocator callbacks, plan shape, paging depth,
   missing level, root/parent alignment, and every root-to-leaf index.
2. Verify the live CR0/CR3/CR4/EFER snapshot. Reject a target root whose physical
   root matches the currently active CR3, including PCID-independent root bits.
3. Require local interrupts disabled and acquire the shared inactive-tree lock
   with a non-blocking atomic compare/exchange.
4. Re-run `paging_plan_map` (compatibility symbol `paging_plan_map_4k`) and
   compare the complete 112-byte plan. Verify ownership of the inactive root
   and existing parent table.
5. Obtain the existing parent table's writable alias and independently walk it
   through the active root. Require exact physical translation, present,
   supervisor, and effective RW permissions. The alias callback separately
   guarantees normal WB cache policy.
6. Allocate `missing_level - leaf_level` fresh table pages, where
   `leaf_level=1` for 4 KiB and `leaf_level=2` for 2 MiB. A 2-MiB plan with
   `missing_level=2` allocates zero tables and commits directly into the existing
   PD. For each allocated page, verify alignment and physical width, validate
   owner state, resolve and walk a writable alias, then zero all 512 entries.
   No table is linked into the inactive root during this preparation phase.
7. Recheck active architectural state, regenerate and compare the full plan,
   revalidate root/parent/new-page ownership and writable aliases, and verify
   that every parent link slot and the final leaf slot remain exactly zero.
8. Issue a memory fence, publish the new parent links from the existing parent
   toward the requested leaf table, install the final PTE/PDE, and fence again. No callback or
   failure-capable operation follows the first link store.

The new parent entries receive P/RW/US/NX restrictions matching the requested
leaf mapping; 2-MiB leaf entries set PS and require 2-MiB alignment. The new
page tables are fully zeroed before any link is published. The operation creates
4-KiB or 2-MiB leaves and never replaces a present mapping, demotes an existing
large page, or edits the live root.

## Rollback and TLB policy

Any failure before publication releases allocated pages in reverse order. If a
release callback fails, the remaining page is a safe unlinked leak and the API
returns `PAGING_ERROR_COMMIT_ROLLBACK`. The existing tree has not been modified
by the backend before publication. Once publication begins, all preconditions
have passed and the routine performs only aligned qword stores into preverified
WB writable aliases.

The target root must be inactive and exclusive. In addition, the owner/lifecycle
callback must prove that the address space has never been activated, or that its
next activation will flush every translation associated with its PCID. Merely
being inactive now does not prevent stale tagged TLB entries from an earlier
activation. The current project has no address-space activation/PCID manager, so
this remains an external precondition. The routine does not execute `INVLPG`,
modify CR registers, write EFER, or switch CR3.

## Validation boundary

`tools/test_paging_full_commit.py` is a Python reference model. It covers four-
and five-level 4-KiB and 2-MiB leaf creation, zero-table 2-MiB commits, variable
missing depth, owner and writable-alias
validation, zero-before-link, final plan and empty-slot revalidation, callback
allocation failure, reverse rollback, failed release/leak reporting, stale
context, inactive-root rejection, IF/lock policy, and absence of TLB operations.
These are reference tests; they do not execute the NASM implementation. NASM is
not installed in the current workspace, so the source has not yet been assembled
or linked. QEMU/OVMF and physical hardware tests remain outstanding.
