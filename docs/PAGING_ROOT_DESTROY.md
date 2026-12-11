# Retired address-space finalization and root-page reclamation

## Scope and safety boundary

Milestone 71 adds a finalization gate for an already-retired, inactive,
never-activated PCID-0 address space. It is not a recursive page-table
teardown engine. The caller must first remove every mapping with the existing
unmap path (or another separately validated path), prune and release all
intermediate tables, and leave the root page itself completely empty.

The finalizer refuses to proceed unless all of the following are true:

- the root inventory is sealed and structurally valid;
- the target descriptor and `PAGING_SPACE_INFO` are both exactly RETIRING;
- the target is not the current CR3 root and the active paging snapshot remains
  valid;
- the address-space pair and complete mapping ledger validate, with
  `mapping_count == 0`;
- the saturating `table_page_release_failures` counter is zero;
- the root resolver and owner-validator callbacks match the registered
  descriptor's exact callbacks and cookies;
- the checked resolver validates the root as exclusively owned
  `PAGE_OWNER_PAGE_TABLE` storage; and
- all 512 root entries are exactly zero. A stale non-present nonzero qword is
  rejected too.

## Transaction ordering

`paging_root_set_finalize_retired` requires IF=0 and acquires the shared
`paging_global_mutation_lock`. After proving the root empty, RETIRING, and
quiescent, it calls `paging_guard_forget_root` to remove root-scoped AP stack
guard reservations before the root-release callback. At this point the root
cannot accept new mappings; a callback failure leaves it RETIRING and
non-mappable, so forgetting these rows is safe and retryable. See
`docs/AP_STACK_GUARD.md`. The finalizer also checks that the finalization context,
root-set descriptor array, `PAGING_SPACE_INFO`, `PAGING_SPACE_CONTEXT`, both
`PAGING_INFO` records, and mapping array have non-overlapping bounded extents.

The root-release callback runs while the root descriptor is still in the
sealed inventory and the global mutation lock is held. The callback must
release exactly the supplied root page as `PAGE_OWNER_PAGE_TABLE`, return 1
only after the allocator commits the release, and make no allocator mutation
when it returns failure. A failed callback leaves the descriptor registered
and the root owned, so a controlled retry remains possible. The callback must
not access or mutate page tables, reacquire the global lock, change CR0/CR3/CR4/
EFER, or enable interrupts.

After a successful root-page release, descriptor compaction and metadata
updates are non-failing: the descriptor is removed, the inventory generation
advances, stale mapping rows are zeroed, and `PAGING_SPACE_INFO.flags` becomes
`PAGING_SPACE_FLAG_DESTROYED`. A destroyed info record is no longer accepted by
`paging_space_validate_pair`. The caller may release `PAGING_SPACE_INFO`,
`PAGING_SPACE_CONTEXT`, `PAGING_INFO`, mapping storage, and any other
address-space metadata only after the finalizer returns success. This routine
does not free caller-owned metadata or mapped data pages.

## Detached-table release failures

A one-page unmap detaches only tables proven empty. If its release callback
fails after a table has been detached, the unmap remains complete and the
physical table page remains allocator-owned (a safe leak). The unmap path now
increments `PAGING_SPACE_INFO.table_page_release_failures`, a saturating
counter in the former reserved dword at offset 56; the `PAGING_SPACE_INFO`
layout remains 64 bytes. Any nonzero counter permanently blocks root
finalization through this API. No silent reset or guessed allocator recovery
is provided.

## Explicit non-goals

- No mapping is removed by the finalizer.
- It does not recursively enumerate or free a nonempty tree.
- It does not release mapped data pages or arbitrary address-space metadata.
- It does not activate/deactivate roots, write CR3, invalidate TLB entries, or
  enable AP/SMP execution.
- It is not called by startup and does not authorize device MMIO.

In particular, the current 4-KiB address-space ledger/unmap path does not
provide an automatic way to tear down every large direct-map leaf. The
all-zero root test deliberately rejects such a root until a separately
validated teardown path removes those mappings. This is fail-closed, not a
claim that every built address space can already be destroyed automatically.

## Validation

`tools/test_paging_root_destroy.py` covers terminal-state transitions, active
root rejection, nonempty ledgers and roots, known detached-table leaks,
owner/resolver failures, allocator-release failure retryability, generation
exhaustion, callback ordering, lock requirements, and source contracts. These
are reference/source tests; they do not execute the NASM implementation.
Native assembly/link and QEMU/OVMF boot remain required before relying on the
code on real hardware.
