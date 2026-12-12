# Physical page allocator metadata — Milestones 18–19 and 161

## Purpose

The kernel now initializes a bounded physical-page allocator metadata layer
from the complete, validated usable-range plan. It copies each candidate into a
kernel-owned free-extent table and initializes an empty ownership ledger. The
metadata is stored in statically reserved kernel BSS, so bootstrapping the
allocator does not require allocating the metadata from the memory it is meant
to manage.

This first allocator layer is extent-based rather than bitmap-based. A free
record describes a contiguous run of pages; an owner record describes a
contiguous run assigned to one nonzero owner tag. A query for an individual
page can be answered by testing whether its address falls inside an owner
record. It does not maintain one metadata byte or bit for every physical page.

## Bounded ABI

`include/page_allocator.inc` defines:

| Record | Size | Maximum | Purpose |
|---|---:|---:|---|
| `PAGE_ALLOCATOR_INFO` | 72 bytes | 1 | Counters, status, metadata pointers, and mutation generation |
| `PAGE_FREE_RANGE` | 16 bytes | 1,024 | Base address and page count |
| `PAGE_OWNER_RANGE` | 24 bytes | 256 | Base, page count, owner ID, and validity |

The initial owner tags distinguish kernel pages, page-table pages, boot
metadata, drivers, and generic callers. They are tags only, not pointers or
process identifiers. The 64-bit generation starts at 1 and increments after
every successful allocation, claim, or release. It never wraps: mutations fail with an
overflow error at `UINT64_MAX`. The generation allows the physical-access
registry to reject mappings that may have become stale after ownership changed.

## Initialization

`page_allocator_init` accepts only a valid `MEMORY_USABLE_INFO` plan. It checks
that the supplied range table fits its declared capacity, the metadata arrays
fit their capacities without pointer overflow, every range is page-aligned and
nonempty, ranges are sorted and disjoint, adjacent ranges have already been
coalesced, and calculated page/byte totals match the planner summary. It then
copies ranges into the free table, zeroes the owner table, and sets the
initialized flag. An empty but valid usable-range plan produces an initialized
allocator with zero free pages.

The kernel calls this initializer immediately after successful usable-range
planning. Initialization is skipped when the inventory or planner is partial,
invalid, or unavailable.

## Metadata-only page claims

`page_allocator_claim` registers one contiguous page extent under a nonzero
owner ID. The requested address and count must be page-aligned/nonzero and the
entire extent must fit inside one current free range. The routine validates
free/owned counters and current table records before changing metadata.

A successful claim removes pages from the free table and appends an owner
record, then increments the allocator generation. The matching free range is removed, trimmed at either edge, or split
for an interior claim. An interior split checks free-table capacity before
mutating either table. Owner-ledger exhaustion, free-table exhaustion,
non-free pages, malformed metadata, and arithmetic overflow leave the free and
owner records unchanged; only `last_error` is updated.

The caller must serialize metadata mutations. The current kernel is
single-processor with interrupts disabled; this is not an SMP-safe allocator or
lock implementation.

## Aligned contiguous allocation — Milestone 161

`page_allocator_allocate` selects the first free extent that can satisfy a
nonzero contiguous page count at a requested power-of-two alignment (expressed
in pages). It scans the allocator's canonical sorted free-range table and uses
page-number arithmetic to round each candidate start upward. The chosen extent
must fit wholly inside one free row; it does not join disjoint ranges.

The calling convention is:

- `RDI`: initialized `PAGE_ALLOCATOR_INFO *`.
- `RSI`: requested contiguous page count.
- `RDX`: power-of-two alignment in pages (for example, 1 for a single-page
  alignment, 512 for a 2-MiB alignment).
- `ECX`: nonzero owner ID.
- `R8`: caller-owned, 8-byte-aligned output slot for the physical base.
- `EAX`: 1 on success, 0 on failure.

The caller must enter with IF clear and own the global paging mutation lock.
The routine checks the SMP reclamation barrier, validates free-range bounds and
accounting, and keeps the lock held from search through its call to
`page_allocator_claim`. The claim path revalidates both ledgers and commits the
free-list/owner-table update. Only after that succeeds is the selected physical
base written to the caller's output slot. The output slot is checked not to
overlap the allocator info, free-range array, or owner array.

This is first-fit allocation, not a general-purpose best-fit/NUMA/zone policy.
It does not split allocations across free extents. Allocation changes only the
allocator's numeric ownership metadata and generation. It does not zero or map
pages, inspect their contents, build page tables, change CR3, or invalidate TLB
state. Callers that need to initialize or access allocated pages must separately
satisfy the verified page-access contract.

## Live runtime smoke — Milestone 164

After the BSP page-table root inventory and SMP mutation-lock coordinator are
initialized, startup calls `page_allocator_runtime_smoke` immediately after
`page_allocator_init` and before `page_access_init`. It takes the shared
mutation lock with IF already clear and performs a real call through the
assembled allocator APIs against the initialized firmware-derived free list.

The smoke first submits a two-page request with alignment 3 and verifies that
the API rejects it, leaves the caller's output sentinel untouched, and changes
no allocator accounting. It then allocates two contiguous pages with a
512-page (2-MiB) alignment, checks the returned address and final owner record,
and verifies the free/owned counters and generation. A release using the
wrong owner must fail with `PAGE_ALLOCATOR_ERROR_OWNER_MISMATCH` without
changing the claim. The exact owner then releases the pages. A second
allocation must return the same first-fit physical base, proving that release
coalesced the free extents back into their original canonical form; the second
claim is then released and all original counters/range counts must be restored.

The page-access registry is initialized only after this smoke completes, so it
captures the allocator's post-smoke generation. The routine returns an
internal stage code on failure; startup prints that code, and the QEMU READY
gate requires the explicit success marker.

This test is metadata-only. It does not read, write, zero, map, or otherwise
dereference the allocated physical pages. It does not build page tables or
change CR0/CR3/CR4/EFER, descriptors, or TLB state. It tests the allocator API
on the BSP only; it is not SMP allocation stress or physical-hardware
validation.

## First verified inactive-root mapping — Milestone 169

The allocator itself remains metadata-only. M169 composes it with the existing
paging commit and address-space ledger APIs. One data page is claimed as
PAGE_OWNER_GENERIC; missing page-table levels are claimed as
PAGE_OWNER_PAGE_TABLE through the full-commit allocator callbacks. The
callback journal enforces LIFO release on pre-publication rollback.

Every new table gets an independently checked writable active-root identity
alias and live WB proof before the commit backend zeros it. The backend
re-plans and revalidates the active context, owner claims, aliases, empty PTE
slots, and MMIO/cache policy under the shared lock before publishing the
intermediate links and leaf. No callback or fallible operation follows the
first link store.

The mapping ledger is updated only after paging_space_register_verified
walks the inactive root and checks target ownership, exact translation, and
supervisor-RW/NX permissions. Startup separately checks the PTE and refreshes
the generation-bound page-access registry with root/data/table aliases after
fresh active-root and WB validation.

The root remains inactive and not activation-ready. Only one 4-KiB mapping
is installed; no full kernel address space, direct map, build/seal, CR3/TLB
transition, or AP mapping is performed. If a failure occurs after PTE
publication, reachable pages remain allocated; the smoke does not claim a
rollback that could free live page-table or mapped-data pages.

## Previous empty inactive-root bootstrap — Milestone 168



The allocator's claim/allocate/release APIs remain metadata-only: their
physical addresses are numeric values, and they never inspect or initialize
page contents. M168 adds a separate `page_allocator_inactive_root_smoke`
that composes the allocator with the trusted paging and verified-access
backends. It allocates exactly one page as `PAGE_OWNER_PAGE_TABLE`, verifies
that the active root maps the physical identity alias with effective
supervisor-RW permissions and PAT index zero, and proves effective WB using
the live cache-policy snapshot.

The smoke rebases the page-access registry after allocation, registers the
verified one-page alias, zeroes the page through `page_access_zero_owned`,
and checks that all 512 qwords are zero. It then constructs a distinct
`PAGING_INFO` snapshot for the empty root, inserts an inactive descriptor
into the already sealed root inventory using allocator-backed owner validation,
and initializes an empty `PAGING_SPACE_INFO` mapping ledger. The expected
postconditions are one additional root descriptor, one root-set generation
increment, an unsealed space with `TLB_FLUSH_REQUIRED`, space generation 1,
and no mapping ledger rows.

The separate root smoke is the only code here that reads/writes the allocated
root page, and it does so only after a verified writable WB alias is registered.
It does not claim that all kernel page-table pages have a direct map. The
registered root is empty, has no child tables or kernel mappings, is not
activation-ready, and is not an AP resource root. Failure handling removes the
inactive descriptor before attempting to release the root page and refreshes
the access registry to the allocator's current generation; the success path
leaves the root allocated and registered.

GitHub Actions run #645 (run ID 48906668501) passed on commit
`aa97e6fcd127e1220229fbd1dd274abc96497b0d`. Native NASM assembly/link,
OVMF/QEMU boot with the required empty-root marker, all host-validation
groups, and NMI/MCE/double-fault/IST1 delivery passed. Final CI outcome
enforcement passed. The test is QEMU/BSP-side only, not physical-hardware or
SMP allocator validation.

## Owner-checked page release — Milestone 19

`page_allocator_release` accepts an initialized allocator, page-aligned base,
nonzero page count, and expected nonzero owner ID. The complete interval must be
contained within one owner record. The owner tag must match exactly; a request
that crosses two owner records, targets an unowned/free range, or supplies the
wrong owner tag is rejected. This deliberately keeps the release ABI narrow:
callers release one claimed extent or a subrange of one claim at a time.

A successful release updates the owner ledger using one of four operations:
remove an exact record, trim its left edge, trim its right edge, or split an
interior release into the two remaining owned extents. An interior split
requires one spare owner slot. The returned pages are inserted into the sorted
free-range list. The insertion coalesces with the previous range, the next
range, or both; a disjoint insertion requires one spare free-range slot.
Adjacent free records are never intentionally left unmerged. A successful
release also increments the allocator generation.

Before mutation, release validates the aggregate page counters, every free
record, every owner record, owner-owner overlap, owner-free overlap, and the
requested containment/owner tag. It computes all capacity and arithmetic
requirements before changing either table. Failed requests update only the
`last_error` field; both ledgers and page counters remain unchanged. Double
release is reported as not-owned, and owner-tag mismatch has its own error
code.

`page_allocator_allocate`, `page_allocator_claim`, and
`page_allocator_release` remain metadata-only. They never touch page contents,
page tables, CR3, or TLB state. Mutations require the global paging lock, IF=0,
and the current SMP reclamation barrier to permit them; the allocator does not
implement an independent lock or online-CPU protocol.

## Multi-page inactive-root consumer — Milestone 170

The M170 startup smoke uses `page_allocator_allocate` to claim a contiguous
two-page `PAGE_OWNER_GENERIC` extent. Each physical page is independently
validated and mapped as a 4-KiB leaf; the address-space ledger represents the
extent as one range with `page_count=2`. The final page-access registry
contains separate verified identity-alias records for both data pages, in
addition to the inactive root and intermediate tables.

The allocator ABI and its metadata-only contract are unchanged. Before the
first leaf is committed, a failed attempt may release the entire two-page
extent under the normal allocator lock and owner checks. Once a leaf has been
published, the pages remain owned so no reachable mapping can reference
released memory. The M170 runtime smoke passed the native OVMF/QEMU and
exception-delivery gates in GitHub Actions run #674
(run ID `48912240051`), implementation commit
`19321e219884a49f338a16aad416d2b7bcc932d9`.

## Three-page interior-unmap consumer — Milestone 173

M173 extends the allocator-backed inactive-root mapping smoke to a contiguous
three-page data extent. The first unmap removes the middle page, splitting one
ledger row into two sorted one-page rows while preserving both outer leaves
and all child tables. The second unmap deletes the lower row; the upper row
compacts into the first slot and the vacated slot is scrubbed. The final unmap
removes the upper leaf and reclaims the complete now-empty child-table chain
through the LIFO release journal.

The runtime checks the ledger generation and exact rows after each operation,
the missing middle/lower translations, the surviving upper translation,
zeroed unused ledger storage, zero release failures, an empty table journal,
and continued ownership of all three data pages plus the inactive root. The
page-access registry is rebased to the final allocator generation.

## Two-page unmap consumer — Milestone 171

M171 drives the checked unmap API with the same allocator-owned two-page
extent introduced in M170. The first 4-KiB unmap trims the address-space ledger
to its surviving sibling and must not release any table because that sibling
still uses the shared path. The second unmap removes the final leaf and
reclaims the complete empty child-table chain through
`page_allocator_mapping_table_release`.

The table callback releases only `PAGE_OWNER_PAGE_TABLE` pages and updates
the mapping smoke's LIFO table journal. On success the journal count and every
journal slot are zero, the address-space ledger count is zero, the release
failure/leak counters are zero, and the inactive root remains owned. Both
`PAGE_OWNER_GENERIC` data pages remain allocator-owned and are not freed by
unmap. The page-access registry is rebased to the final allocator generation.

This is runtime-tested in OVMF/QEMU as part of M171; it does not change the
metadata-only contract of the allocator's ordinary claim/release interface.
The unmap consumer explicitly supplies a checked active-root alias resolver
and allocator-backed table release callback. It neither activates the target
root nor performs CR3/TLB operations.

## Safety boundary

Allocation, claim, and release modify only kernel-owned BSS metadata. They do not:

- Read from or write to the physical pages represented by a claim.
- Zero page contents or initialize page-table contents.
- Verify that arbitrary physical ranges are mapped in the active address space.
- Create, alter, or reclaim page tables; modify CR0/CR3/CR4/EFER; or invalidate
  TLB entries.
- Reclaim ACPI, boot-services, runtime, MMIO, persistent, unaccepted, or other
  non-conventional firmware ranges.
- Enable interrupts, start additional processors, or provide synchronization.

Consequently, the allocator's three core APIs are ownership/accounting operations only. `docs/PAGE_ACCESS.md` defines the generation-bound verified mapping contract and guarded zero routine. M168 composes these APIs with the separate page-access, walker, and cache-policy backends to initialize one empty inactive root page; it does not change the contract of claim/allocate/release themselves. SMP synchronization and a complete firmware-bootstrap mapping model remain future work.

## Validation

`tools/test_page_allocator.py` is a Python reference model covering
initialization, total/capacity mismatches, canonical-range validation, empty
plans, claim trimming/splitting/removal, exact owner-matched release, partial
release trimming/splitting, previous/next/both-neighbor coalescing, disjoint
insertion, wrong-owner and double-release rejection, crossing-owner rejection,
metadata capacity failures, arithmetic overflow, and transactional failure
behavior. `tools/check_source.py` checks the ABI layouts, build integration,
startup ordering, all three mutation APIs, backward shifts with direction-flag restoration,
and the absence of control-register/TLB changes.

M161 CI validation: GitHub Actions run #563 (run ID 48898102540)
passed all 18 workflow steps for implementation commit
`828d3350339a14d8c9505cdcf2f4bd3d7db0d41d`. The pipeline passed source/ABI
audits, all host reference suites, native NASM assembly/link, ordinary
OVMF/QEMU boot, and NMI/MCE/double-fault QEMU delivery gates.

M164 connects a bounded live metadata-only smoke to normal startup.
GitHub Actions run #586 (run ID 48902002836) passed all host-validation groups,
native NASM assembly/link, normal OVMF/QEMU boot with the explicit smoke
success marker, and the isolated NMI, machine-check, and double-fault/IST1
delivery tests. Final outcome enforcement passed on commit
`a06625a238b8d87006cee43343f9f571cbe4285c`. The QEMU gate requires the smoke
marker, and the exception-delivery runs inherit that same startup gate. This
does not construct an inactive root, zero allocated pages, or perform a CR3
transition. Physical-hardware validation remains outstanding.
