# Physical page allocator metadata — Milestone 18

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
| `PAGE_ALLOCATOR_INFO` | 64 bytes | 1 | Counters, status, and metadata pointers |
| `PAGE_FREE_RANGE` | 16 bytes | 1,024 | Base address and page count |
| `PAGE_OWNER_RANGE` | 24 bytes | 256 | Base, page count, owner ID, and validity |

The initial owner tags distinguish kernel pages, page-table pages, boot
metadata, drivers, and generic callers. They are tags only, not pointers or
process identifiers.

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
record. The matching free range is removed, trimmed at either edge, or split
for an interior claim. An interior split checks free-table capacity before
mutating either table. Owner-ledger exhaustion, free-table exhaustion,
non-free pages, malformed metadata, and arithmetic overflow leave the free and
owner records unchanged; only `last_error` is updated.

The caller must serialize metadata mutations. The current kernel is
single-processor with interrupts disabled; this is not an SMP-safe allocator or
lock implementation. There is no release/free API yet. The owner ledger is
bounded and append-only until a later milestone adds carefully validated
release and coalescing.

## Safety boundary

These operations modify only kernel-owned BSS metadata. They do not:

- Read from or write to the physical pages represented by a claim.
- Zero page contents or initialize page-table contents.
- Verify that arbitrary physical ranges are mapped in the active address space.
- Create, alter, or reclaim page tables; modify CR0/CR3/CR4/EFER; or invalidate
  TLB entries.
- Reclaim ACPI, boot-services, runtime, MMIO, persistent, unaccepted, or other
  non-conventional firmware ranges.
- Enable interrupts, start additional processors, or provide synchronization.

Consequently, `page_allocator_claim` is an ownership/accounting operation only.
A later milestone must define the physical-to-virtual access policy, safe page
zeroing, locking, release semantics, and the bootstrap mapping model before
claimed pages are used as memory.

## Validation

`tools/test_page_allocator.py` is a Python reference model covering
initialization, total/capacity mismatches, canonical-range validation, empty
plans, left/right trimming, interior splitting, exact removal and compaction,
owner IDs, duplicate/non-free claims, arithmetic overflow, owner/free metadata
capacity failure, and counter corruption. `tools/check_source.py` checks the
ABI layouts, build integration, startup ordering, bounded capacities, and the
absence of control-register/TLB changes.

These tests do not execute the NASM routines. NASM is not installed in the
current workspace, so the new module has not been assembled or linked. QEMU and
OVMF are also unavailable, so no virtual boot or target-hardware validation
has been performed.
