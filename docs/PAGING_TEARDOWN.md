# Bounded retired address-space teardown orchestration — Milestone 72

## Scope

`paging_space_teardown_step` coordinates the existing one-page unmap routine
and the existing retired-root finalizer. It is a bounded, resumable controller,
not a recursive page-table walker. Each invocation removes at most the
caller-selected number of ledger-backed 4-KiB leaves (1 through 256), using
`paging_space_unmap_page` for every mutation. Once the mapping ledger is empty,
it delegates the final root-page ownership and inventory transaction to
`paging_root_set_finalize_retired`.

The controller is opt-in and requires the current BSP-only synchronization
contract: interrupts disabled, one shared `paging_global_mutation_lock`, and no
AP or other CPU concurrently accessing or changing the target root. It does
not run from startup and does not activate/deactivate CR3.

## Context ABI

`PAGING_SPACE_TEARDOWN_CONTEXT` is 72 bytes and contains pointers to:

- the retired `PAGING_SPACE_INFO` and its `PAGING_SPACE_CONTEXT`;
- a fully configured `PAGING_SPACE_UNMAP_CONTEXT`, including writable alias
  and intermediate-table release callbacks; and
- a `PAGING_ROOT_SET_FINALIZE_CONTEXT`, including the root-page release
  callback.

`page_budget` is bounded to 1..256 successful 4-KiB unmaps per call. The
cumulative `pages_unmapped` and `tables_reclaimed` counters, `last_status`,
`last_detail`, and lifecycle `state` are outputs. The caller-owned context and
all records/arrays that it may update must remain resident and non-overlapping
until the state becomes COMPLETE.

## Step sequence

1. Validate the context ABI, pointer alignment/overflow, nested-context
   identity, and required callback presence. The finalizer and unmap contexts
   must refer to the exact same `PAGING_SPACE_INFO`/`PAGING_SPACE_CONTEXT` pair
   and root physical address.
2. Require IF=0, acquire the global page-table mutation lock, and validate the
   inactive RETIRING space pair, complete sorted mapping ledger, known table
   release-failure counter, sealed root set, and mapping/root descriptor array
   extents. The controller's progress context must not overlap any of them,
   and the root-descriptor array must not overlap the mutable unmap context.
3. Snapshot the first mapping row's virtual base and owner while locked, then
   release the lock before calling `paging_space_unmap_page`. That child owns
   the lock for its own full verification/mutation transaction and revalidates
   the exact mapping row before its first PTE store.
4. On successful unmap, accumulate exactly one removed 4-KiB leaf and the
   child's reported intermediate-table reclaim count. Repeat until the
   per-call budget is consumed, then return IN_PROGRESS. A subsequent call
   resumes from the first remaining ledger row; no persistent cursor can go
   stale when the child splits or compacts mapping records. Before each next
   snapshot, the sealed root inventory is revalidated alongside the pair and
   ledger.
5. A nonzero `table_page_release_failures` or child `leaked_count` stops the
   controller. The unmap may already have committed the PTE removal, but the
   detached table remains allocator-owned and root finalization is forbidden.
6. When the ledger is empty, call `paging_root_set_finalize_retired`. Only a
   successful finalizer result becomes COMPLETE. The finalizer independently
   checks all 512 root entries and performs the root-page release while its
   descriptor remains in the sealed inventory.

## Status and retry behavior

- `COMPLETE`: root page released, root descriptor removed, and the space record
  marked DESTROYED by the existing finalizer. Caller-owned metadata is not
  released by this controller.
- `IN_PROGRESS`: this call exhausted its page budget while mappings remain.
- `BLOCKED` state with `RESIDUAL`: ledger empty but the root is not empty. This
  is expected for address spaces that still contain untracked leaves, including
  the current RAM direct map built with 2-MiB pages.
- `BLOCKED` with `UNSUPPORTED`: the unmap policy explicitly rejects the first
  tracked leaf (for example, a huge or global leaf). A missing/stale ledger
  translation is reported as UNMAP, not misclassified as an unsupported leaf.
- `BLOCKED` with `LEAKED`: at least one detached intermediate-table release
  failed or a prior leak is recorded. The controller will not guess how to
  recover an unreachable still-owned page.
- `BLOCKED` with `UNMAP` or `FINALIZE`: the child operation failed. The exact
  child status is retained in `last_detail`; a caller may retry only after the
  underlying validation/callback issue is resolved.
- `LOCKED`: interrupts are enabled or the shared lock is unavailable. No
  mapping mutation is attempted.

Calling again after COMPLETE returns COMPLETE without dereferencing the
released address-space structures. The context itself must remain valid for
that idempotent status check.

## Explicit limits

This milestone drains only mapping rows that the existing 4-KiB ledger and
`paging_space_unmap_page` can represent. It does not remove untracked direct-map
leaves, split 2-MiB/1-GiB leaves, release mapped data pages, recursively walk
and rewrite an arbitrary tree, or free caller-owned `PAGING_SPACE_INFO`,
`PAGING_SPACE_CONTEXT`, `PAGING_INFO`, mapping storage, or callbacks. In a
normal built address space the direct-map leaves can therefore leave the root
nonempty; the controller reports RESIDUAL and the existing finalizer keeps the
root registered and allocated. This is deliberate fail-closed behavior, not a
claim that every address space can yet be destroyed automatically.

The next engineering stage must add a separately validated path for the
remaining large-page and untracked direct-map mappings, plus complete ownership
accounting for all reachable and detached table pages. Native NASM assembly,
linking, relocation inspection, and QEMU/OVMF boot remain mandatory before
using any teardown path on hardware. No CR3 activation, PCIe access, USB write,
or target-SSD write is performed here.

## Validation

`tools/test_paging_teardown.py` provides 40 reference-model and source-contract
checks covering bounded progress, resume ordering, child unmap failures, huge
and untracked residuals, table/root release failures, lock/IF requirements,
budget limits, caller data/metadata retention, array alias rejection, inventory
revalidation, and the finalizer boundary. It does not execute NASM machine code.
