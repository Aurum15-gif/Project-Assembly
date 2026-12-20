# Physical page allocator

## Purpose and ownership model

The kernel initializes a bounded physical-page allocator from the validated
usable-memory plan. It copies free extents into kernel-owned BSS tables and
starts with an empty owner ledger. It uses extent records rather than a bitmap:
each free or owned row describes a contiguous run of pages.

The implementation is Rust in `kernel/rust/src/mm/allocator_init.rs`,
`allocator_claim.rs`, `allocator_owner_validation.rs`,
`allocator_mapping.rs` and `allocator_tables.rs`. The shared record and
constant ABI remains in `include/page_allocator.inc`. The retired
`kernel/mm/page_allocator.asm` module is no longer assembled or linked.

## Bounded ABI

| Record | Size | Limit | Contents |
|---|---:|---:|---|
| `PAGE_ALLOCATOR_INFO` | 72 bytes | 1 | State, free/owned counters, table pointers and generation |
| `PAGE_FREE_RANGE` | 16 bytes | 1,024 | Physical base and page count |
| `PAGE_OWNER_RANGE` | 24 bytes | 256 | Physical base, page count, owner tag and validity |

Owner tags identify kernel pages, page-table pages, boot metadata, drivers,
generic callers, AP resources and user images. They are nonzero identifiers,
not pointers or process IDs.

The allocator generation begins at one and advances after every successful
claim or release. Mutations reject generation overflow rather than wrapping,
so users of the page-access registry can detect stale ownership snapshots.

## Initialization

`page_allocator_init` accepts only a complete, valid usable-memory plan. It
checks the descriptor table extent and capacity, aligned nonempty ranges,
sorted non-overlapping and already-coalesced intervals, pointer arithmetic and
the planner's page totals. It then copies the free ranges, clears the owner
table and publishes the initialized flag. An empty but valid plan produces an
initialized allocator with no free pages.

Kernel startup calls the initializer after usable-range planning. The normal
page-access registry is initialized later, after allocator startup smoke tests
have completed and the allocator generation is stable.

## Mutation contract

`page_allocator_claim` moves a wholly free extent into the owner ledger. It
removes, trims or splits the matching free row and checks both table capacities
before changing either ledger.

`page_allocator_allocate` selects the first free extent that fits a
nonzero contiguous page count at a power-of-two alignment expressed in pages.
It does not combine separate extents. Its output address is written only after
the claim succeeds, and the output slot must not overlap allocator metadata.

`page_allocator_release` accepts an extent wholly contained in one owner row
and requires the expected owner tag. It can remove, trim or split the owner
record, then inserts the released pages into the sorted free list and merges
previous and/or next adjacent ranges. A release that crosses owner rows, frees
unowned pages or supplies the wrong owner is rejected.

Every mutation validates the ledgers, counters, capacities and checked
arithmetic before committing changes. A failed operation updates the error
field but leaves both tables and the accounting counters unchanged.

The caller must own the shared paging mutation lock with interrupts disabled
and pass the current SMP reclamation barrier. The allocator does not acquire
or release this lock on behalf of callers. Allocation, claim and release only
change numeric ownership metadata: they do not access or initialize the
physical pages, alter page tables, write control registers or invalidate TLBs.

Physical address zero is reserved as the allocation failure sentinel. Both
initialization and subsequent ledger scans reject extents starting there.

## Owner validation and page access

The owner-validation callbacks prove that a physical extent is covered by the
expected owner record. The table-owner callback is used by paging operations
for exclusive page-table claims; the mapping-owner callback is used to verify
the caller-owned target pages and their mapping permissions. The table and
user-image claim callbacks take their snapshot under the mutation lock.
They reject a wrapping owner array, a zero generation or any second record
covering the requested page, even if it has a different owner.

Page contents may be accessed only through the separate generation-bound
page-access registry. The allocator mapping adapters first walk the active
root to prove an identity or installed direct-map alias, check supervisor
writable permissions and the live WB cache policy, then register the verified
alias. The page-access zero operation uses that registry; an allocator claim
alone never grants permission to dereference the physical address.

## Allocator runtime smoke

Startup calls the Rust `page_allocator_runtime_smoke` after allocator
initialization with interrupts disabled. It takes the shared mutation lock and
exercises the real allocator APIs against the initialized free list:

1. An invalid non-power-of-two alignment is rejected without changing the
   caller's output sentinel or allocator counters.
2. A two-page, 2-MiB-aligned extent is allocated, and the output address,
   owner row, counters and generation are checked.
3. A release with the wrong owner is rejected without changing the live claim.
4. The correct owner releases the extent. A second first-fit allocation must
   reuse the same physical base, proving the free extent was coalesced; it is
   then released as well.

The smoke verifies that the original free/owned accounting and range counts
are restored before the page-access registry captures the new generation.

## Empty inactive-root bootstrap

The separate `page_allocator_inactive_root_smoke` composes the allocator with
the trusted page-table walker and verified-access services. It allocates one
page as `PAGE_OWNER_PAGE_TABLE`, verifies its active identity translation,
supervisor RW permissions and effective WB cache policy, registers the alias,
and zeroes the page through the page-access registry.

It then prepares a distinct paging record for the empty root, registers the
root as inactive in the root inventory and initializes an empty
`PAGING_SPACE_INFO` ledger. The root remains inactive and is not activation
ready. On failure after allocation, cleanup unregisters the inactive
descriptor before releasing the root page, then refreshes the page-access
registry to the allocator's current generation.

## Four-page inactive mapping and unmap smoke

The Rust `page_allocator_inactive_mapping_smoke` exercises the existing
planner, full commit, address-space ledger and checked unmap APIs against that
empty inactive root. It claims one contiguous four-page
`PAGE_OWNER_GENERIC` data extent. It maps the first two pages as user
read-only executable leaves, then maps the next two as user writable NX
leaves. The two extents are recorded as separate two-page ledger rows with a
one-page virtual hole between them.

Each leaf is planned immediately before commit. The first plan must identify
the absent intermediate-table path; subsequent plans must observe the path
created by the earlier commit. The full commit uses allocator-backed
page-table callbacks. Each new table is checked against its
`PAGE_OWNER_PAGE_TABLE` claim and verified through a writable active-root
identity alias before the commit backend initializes and publishes it.

After both ledger rows are registered, the smoke independently walks all four
translations, checks physical addresses and effective user/RW/NX permissions,
and verifies that the virtual hole remains absent. It also revalidates every
child-table owner claim and writable identity alias before unmapping.

The smoke removes the four leaves individually. It checks the mapping ledger
after each removal, confirms that surviving leaves remain mapped and removed
leaves become absent, and ensures no table is released while another mapping
still uses it. The last unmap must empty the ledger and reclaim the complete
shared child-table chain through the LIFO table-release callback. The inactive
root itself and all four generic data pages remain allocated; unmapping does
not release caller-owned data.

On success, the table journal is empty, no detached table was leaked, the
space retains its valid-but-flush-required inactive state, and the page-access
registry is rebuilt at the final allocator generation with verified identity
aliases for the root, four data pages and no remaining child tables.

Failure handling is deliberately conservative. Before any page-table
publication, an allocation failure may return the temporary data extent under
the shared lock. Once a commit has published a mapping, a later failure must
not free pages that may still be reachable. The smoke preserves their ownership
and refreshes the access registry to describe the remaining root, data and
table pages. It never claims rollback after publication when that rollback
could leave a live page-table entry pointing at freed memory.

The mapping smoke does not activate the target root, load CR3, issue TLB
invalidations or build a complete process/kernel address space. The map/unmap
APIs remain responsible for their own validation and serialization.

## Validation coverage

`tools/test_page_allocator.py` contains the allocator reference-model tests,
Rust ABI behavior tests and the host-harness tests for both startup smokes.
The inactive-mapping behavior case checks the RX and RW+NX mappings, the
unmapped virtual hole, all four unmaps, table reclamation, allocator
accounting, page-access generation refresh, and both pre-commit and
post-commit failure ownership.

`tools/check_source.py` checks record layouts, Rust ABI exports, startup
ordering, build integration and the absence of the retired NASM allocator
object. GitHub Actions on the exact PR head is the authoritative build and
QEMU validation gate.
