# One-page inactive address-space unmap — Milestone 27

## Milestone 172 ledger-slot hygiene

After whole-row removal and sorted-tail compaction, the backend decrements
`mapping_count` and zeroes exactly the first unused `PAGING_SPACE_MAPPING`
slot. Its address is derived from the reduced count, so the scrub is confined
to caller-provided capacity and cannot overwrite a live record. This is
metadata hygiene only; PTE mutation, child-table reclamation, data-page
ownership, and inactive-root TLB policy are unchanged.

## Milestone 173 runtime coverage

The allocator-backed startup smoke now drives the interior-split path with a
three-page contiguous mapping. Removing the middle page must leave two sorted
one-page ledger rows and preserve both outer translations. Removing the lower
page then compacts the upper row and scrubs the vacated slot; removing the
upper page finally empties the ledger and permits bottom-up table reclamation.
The smoke checks generation increments, exact translations, the unused slot,
release counters, retained data-page ownership, and retained inactive root.
The reference model exercises the same split/compact/prune sequence.

## Scope and TLB policy

`kernel/mm/paging_unmap.asm` implements `paging_space_unmap_page` for one
4-KiB virtual page in an exclusive, private address space that has **never been
activated** and is not the currently active CR3 root. It does not support an
active address space, a previously activated address space, a sealed root,
global leaves, huge leaves, demotion, or SMP writers.

The implementation is intentionally limited to never-activated roots. Since
the target root has never been loaded, no non-global translation for that root
can have been inserted into the TLB. The ledger also rejects global leaves.
Therefore this operation does not need `INVLPG`/`INVPCID`, a CR3 reload, or a
remote TLB shootdown. It preserves `PAGING_SPACE_FLAG_TLB_FLUSH_REQUIRED` so
any future activation must perform the required PCID-0 flush before loading
the root. An inactive-but-previously-activated root is rejected; inactivity
alone is not a TLB-safety guarantee.

## ABI

`PAGING_SPACE_UNMAP_CONTEXT` is 56 bytes:

| Field | Meaning |
|---|---|
| `space_context` | Existing `PAGING_SPACE_CONTEXT` with target/active paging records, read-only resolver, owner validators, and shared serialization lock |
| `writable_alias_resolver` | `RDI=table physical page`, `RSI=cookie`; returns a stable virtual alias in the active root |
| `writable_cookie` | Writable-alias callback cookie |
| `release_table_page` | `RDI=detached table PA`, `RSI=PAGE_OWNER_PAGE_TABLE`, `RDX=cookie`; returns `EAX=1` only when that exact page is released |
| `release_cookie` | Table-page release callback cookie |
| `reclaimed_count` | Output count of successfully released intermediate table pages |
| `leaked_count` | Output count of detached table pages whose release failed |
| `flags` | Must equal `PAGING_SPACE_UNMAP_CONTEXT_VALID` |
| `reserved` | Must be zero |

Call ABI:

`paging_space_unmap_page(RDI=SPACE_INFO *, RSI=UNMAP_CONTEXT *, RDX=virtual page, RCX=expected owner ID)` returns zero on success or a `PAGING_SPACE_ERROR_*` code.

The table-owner validator used by `PAGING_SPACE_CONTEXT` must guarantee that
each page-table page is owned exclusively by this address-space tree, has only
one incoming parent link (except the root), and is not shared with another
address space. The writable alias callback must guarantee a permanent kernel direct-map
alias: supervisor, writable, normal-WB, and independent of the page's current
allocator ownership. It must not create a temporary per-page window that needs
to be torn down when the table page is released. The alias remains a valid
physical direct-map address after ownership is returned to the allocator. The
routine independently walks each alias through the active root and checks exact
translation and effective permissions. Callbacks must not alter
CR0/CR3/CR4/EFER or page-table contents.

## Transaction sequence

1. Validate the address-space pair and ledger, confirm the target root is
   inactive, unsealed, and never activated, require `IF=0`, and acquire the
   existing shared non-blocking address-space lock.
2. Find the one mapping-ledger record containing the requested VA. Verify the
   expected owner, physical-page ownership, exact 4-KiB translation, effective
   write/user/NX policy, and reject the global bit.
3. Resolve and owner-check every table page from root to PT. Capture each
   table's physical address, read alias, writable alias, link index, and exact
   entry. Independently walk all writable aliases through the active root. The
   writable alias may be covered by a 4-KiB, 2-MiB, or 1-GiB active-root leaf;
   the walk must still resolve the exact requested table frame and prove
   effective present, supervisor-RW permissions.
4. Scan from the PT upward. A child table is reclaimable only when every entry
   except the one target leaf or child link is exactly zero. Stop at the first
   table that contains any other nonzero entry; never reclaim the root.
5. Revalidate the active architectural snapshot, target owner, full ledger
   generation and row, every path link, every alias, and the exact leaf again.
   All callbacks and failure paths complete before the first page-table store.
6. Clear the leaf PTE, then clear each prevalidated parent link for a table
   proven empty. No callback or error path runs between the first PTE clear and
   completion of page-table and ledger updates.
7. Remove the mapping record, trim its left/right edge, or split it into two
   records when the removed page was in the middle. Increment the space
   generation. The mapped data page remains owned by the caller.
8. Release detached intermediate table pages from leaf level toward the root.
   If a release callback fails, the detached page remains owned and is reported
   in `leaked_count`; the completed unmap is not retried or misreported as an
   unmap failure. Successfully released pages increment `reclaimed_count`.

The address-space ledger and page-table tree must use the same lock for every
writer. The implementation remains BSP-only. Enabling APs, permitting another
CPU to walk or modify this root, or activating this root requires an SMP-safe
lock protocol and a full PCID/TLB lifecycle design.

## Ownership behavior

The unmap operation never releases the mapped data page. A physical page may
have aliases or other owners outside this address-space ledger. The caller must
prove that no other mapping or subsystem references the data page before
calling `page_allocator_release`. Only detached, exclusive intermediate
page-table pages are offered to the page-table release callback.

If a table release fails after its parent link was cleared, the page is an
unreachable but still-owned leak. It is not returned to the free list and is
not reused. A failure to validate any page, alias, or table occurs before the
first page-table store and leaves both the tree and the mapping ledger intact.

## Validation boundary

`tools/test_paging_unmap.py` is a reference model. It covers four-/five-level
pruning, sibling preservation, exact/edge/interior ledger updates, ownership
and permission checks, global/huge rejection, stale/active/sealed roots,
lock/IF policy, alias failures, capacity/generation limits, release leaks, and
retention of data-page ownership. It does not execute the NASM module.

The module is linked into the kernel and is exercised by the M171
startup smoke against two adjacent pages in an inactive root. The smoke checks
that the first unmap preserves the second mapping and reclaims no shared table,
then removes the second mapping and verifies that every now-empty child table
is reclaimed, the ledger is empty, the root and data pages remain owned, and
the page-access registry matches the final allocator generation.

The reference model includes a two-page trim-then-prune sequence and a source
contract for all supported active-root alias leaf sizes. The M171 OVMF/QEMU
runtime path and exception-delivery gates passed in GitHub Actions run #719;
final documentation-inclusive validation passed in GitHub Actions run #737
(run ID `48914977303`) on commit
`93621c730670e124dfbd52bc29f21f1e6ed93417`. This startup smoke remains BSP-only and leaves the root
inactive; physical hardware, SMP, activation, and TLB lifecycle validation are
still required before production use.
