# Usable physical-memory candidate plan — Milestone 17

## Purpose

The kernel now derives a bounded list of page-aligned candidate ranges from the
Milestone 16 typed UEFI memory inventory. The result is a planning record for a
future physical-page allocator; it does not allocate, free, map, or initialize
physical memory.

## Fail-closed input requirements

The planner accepts only a complete inventory:

- `MEMORY_MAP_FLAG_VALID` must be set.
- Partial, truncated, rejected-entry, counter-overflow, or rejected-reservation
  flags cause the plan to be rejected.
- Every descriptor must have a stored detail record, with no missing entries.
- All five boot reservation overlays must be present and valid.
- Descriptor ranges must be nonempty, page-aligned, and non-wrapping.
- The output array must be valid, nonempty, and no larger than 1024 entries.

Overlapping conventional descriptors are rejected. They are ambiguous ownership
information and must not create duplicate references to the same physical page.
Adjacent conventional descriptors are permitted and may be merged after
normalization. Any descriptor carrying the EFI runtime attribute is withheld
from general candidates even if its type is unexpectedly marked conventional;
it is subtracted as a blocker. Overlap between a conventional descriptor and a
reserved/runtime range is handled conservatively by subtracting the blocked
portion. Overlapping conventional descriptors remain a fatal ambiguity, even
when one has been marked cache-ineligible.

## Range construction

For every `EfiConventionalMemory` descriptor, the planner begins with one
candidate interval only when its cacheability attributes advertise WB and it
has no read-protected, write-protected, read-only, persistent, specific-purpose,
CPU-crypto, hot-pluggable, or ISA-specific semantics. The inventory marks
other conventional ranges `MEMORY_RANGE_FLAG_MAP_INELIGIBLE`; those pages are
not handed to the allocator. This is a capability filter, not proof of the
effective PAT/MTRR/PTE cache mode. The planner subtracts every other typed
firmware descriptor, because all non-conventional types are reserved from
general allocation. It then subtracts all five boot-owned overlays:

1. Kernel image including its in-memory BSS footprint.
2. Boot information block.
3. Full 1 MiB UEFI memory-map allocation.
4. GOP framebuffer.
5. AP trampoline.

Explicit overlay starts are rounded down to the containing 4 KiB page and their
exclusive ends are rounded up to the next page. This prevents partial pages
containing boot-owned bytes from being exposed as candidates. Descriptor
intervals are already page-aligned by inventory validation.

The planner supports full removal, left-edge trim, right-edge trim, and interior
splits. It stores at most 1024 output ranges. Capacity exhaustion, arithmetic
overflow, malformed records, or conventional-range overlap leave the plan
without its VALID flag. On success, ranges are sorted by physical base, adjacent
ranges are coalesced, and total candidate bytes and pages are recorded.

## ABI and integration

`include/memory_info.inc` defines:

| Record | Size | Purpose |
|---|---:|---|
| `MEMORY_USABLE_RANGE` | 16 bytes | Page-aligned base and byte length |
| `MEMORY_USABLE_INFO` | 48 bytes | Status, counts, totals, output pointer and capacity |

`memory_map_plan_usable` runs immediately after the complete physical-memory
inventory and before ACPI startup consumers. A partial inventory skips planning.
The kernel emits a serial status message for complete or unavailable plans.

## Safety boundary

This is not a page allocator. The output is only a set of physical-address
candidates derived from firmware ownership metadata. The kernel does not prove
that each candidate is currently mapped in its virtual address space, and it
does not use the ranges for arbitrary loads or stores. There is no bitmap, page
allocation/free interface, memory zeroing, ACPI reclaim, boot-services reclaim,
page-table management, CR3 update, or TLB invalidation in this milestone.

A future physical allocator must define mapping/access rules, reserve its own
metadata pages, account for firmware runtime regions, choose an explicit policy
for ACPI Reclaim and boot-services memory, and test under real UEFI firmware.

## Validation

`tools/test_memory_planner.py` exercises a Python reference model for page
rounding, descriptor and boot-reservation subtraction, full-range removal,
left/right trims, splitting, sorting, adjacent-range merging, conventional-range
overlap rejection, runtime-attributed range exclusion, partial inventory
rejection, and output-capacity failure.
`tools/check_source.py` checks the ABI, startup call ordering, bounds, and
read-only contract. Rust tests call the exported planner with synthetic
inventories to check page-zero exclusion, overlapping and adjacent inputs,
runtime blockers, rounded overlays, capacity errors and overflow.
