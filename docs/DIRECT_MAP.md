# Allocator-RAM direct-map layout — Milestone 28

## Purpose and status

The kernel now derives a bounded high-half direct-map layout for the exact
physical ranges offered to the page allocator. It provides a validated
physical-to-prospective-virtual offset query, but it does **not** install page
tables. Every successful `DIRECT_MAP_INFO` is marked
`DIRECT_MAP_FLAG_PLAN_ONLY`; returned addresses must not be dereferenced.

The planned window covers allocator-managed RAM only. It intentionally excludes
boot-owned reservations, non-conventional memory, runtime-attributed memory,
MMIO, persistent/unaccepted memory, and conventional descriptors whose UEFI
attributes are not eligible for ordinary WB RAM use.

## Window layout

The planner chooses the first address in the canonical upper half:

| Paging mode | Virtual bits | Prospective direct-map base |
|---|---:|---:|
| Four-level | 48 | `0xFFFF800000000000` |
| Five-level | 57 | `0xFF00000000000000` |

For a physical address `P` contained in one planned extent, the prospective
virtual address is `direct_map_base + P`. The complete physical interval must
fit below the active mode's lower-canonical boundary and within the CPU's
reported physical-address width. A four-level machine with a large MAXPHYADDR
may still plan a low physical subset that fits the 47-bit offset window; it
cannot map allocator extents above that window.

Each `DIRECT_MAP_RANGE` stores physical base, prospective virtual base, page
count, and validity. The output is sorted, disjoint, and coalesced because it
inherits the strict `MEMORY_USABLE_INFO` contract. The plan records aggregate
page/byte totals, highest physical end, paging mode, and the backing array
capacity.

## WB eligibility and allocator integration

Milestone 28 also tightens candidate creation. A conventional descriptor is
excluded from the usable allocator plan when its cacheability bits do not
advertise WB, or when it carries read-protected, write-protected, read-only,
persistent, specific-purpose, CPU-crypto, hot-pluggable, or ISA-specific
semantics. The inventory records `MEMORY_RANGE_FLAG_MAP_INELIGIBLE`, and the
usable-range planner skips those extents. This prevents the physical allocator
from handing out pages that the prospective normal-RAM direct map deliberately
omits.

The EFI WB descriptor attribute is only an eligibility/capability filter. It
does not prove the *effective* memory type of a future mapping. Milestone 29
adds a read-only PAT/MTRR snapshot and validates that every planned interval
resolves to MTRR WB while PAT entry zero is WB and CR0 caching is enabled. A
successful verification sets `DIRECT_MAP_FLAG_CACHE_WB_VERIFIED`, but the plan
remains `DIRECT_MAP_FLAG_PLAN_ONLY`: no direct-map PTE exists and the returned
VA is still not dereferenceable. See `docs/CACHE_POLICY.md`.

A future installer must use PAT index zero (PWT=PCD=PAT=0) for each normal-RAM
leaf, recheck cache policy on every CPU that will access the map, and prevent
conflicting aliases. It must also preserve the project's W^X and page-ownership
policies.

## Operations

### `direct_map_plan_build`

Accepts a validated `PAGING_INFO`, complete `MEMORY_USABLE_INFO`, and caller
storage for a bounded output ledger. It validates paging-mode consistency,
physical and lower-canonical bounds, source alignment, sorted/coalesced ranges,
aggregate totals, reserved fields, pointer arithmetic, and disjointness of every
input/output metadata extent. It writes the output `VALID | PLAN_ONLY` record only after the
entire source plan passes validation.

The kernel invokes this planner after `memory_map_plan_usable` succeeds and
before initializing the physical allocator. An unavailable direct-map plan is
reported diagnostically but does not prevent the kernel from continuing its
existing boot path.

### `direct_map_plan_address`

Accepts a physical address and nonzero byte length. It revalidates the bounded
range ledger and requires the complete interval to fit inside one coalesced
physical extent. Requests that cross a hole or leave allocator-managed RAM are
rejected. On success it returns the corresponding *prospective* high-half VA.

The API does not return a C-style pointer, does not read or write the address,
and does not prove a PTE currently maps it. Callers must not dereference the
value until a future paging commit/activation stage installs the complete map
and a separate verifier checks each translation and effective cache policy.

## Page-size strategy for the future installer

Milestone 30 adds 2-MiB PDE leaf preflight and inactive-root commit support.
The future direct-map installer should use aligned 2-MiB leaves for fully
covered interior extents and 4-KiB PTEs only for unaligned boundary fragments.
This matters for the target's 16-GiB memory configuration: mapping the entire
range with 4-KiB leaves would require 8,192 PT pages, exceeding the current
256-record page-table ownership ledger. A contiguous 16-GiB region needs only
16 page-directory pages for 2-MiB leaves, plus the upper-level tables. Fragmented
extents may require more tables, so the installer must still count allocations
before commit and fail closed on metadata-capacity exhaustion.

The 2-MiB commit primitive remains inactive-root-only. It does not make the
prospective direct-map addresses dereferenceable, and no direct-map PTEs are
installed by the current startup path.

## ABI

`include/direct_map.inc` defines:

| Record | Size | Purpose |
|---|---:|---|
| `DIRECT_MAP_RANGE` | 32 bytes | Physical range, prospective VA, page count, flags |
| `DIRECT_MAP_INFO` | 72 bytes | Status, mode, totals, range-array pointer and capacity |

The direct-map module does not modify CR0, CR3, CR4, EFER, page-table entries,
PAT, MTRRs, or TLB state. Its cache verifier only reads PAT/MTRR MSRs and adds
a proof marker; it does not install a mapping. It does not register
`PAGE_ACCESS_RANGE` records and does not enable guarded page zeroing. Startup
logs the layout as planned and cache-verified, not installed.

## Validation

`tools/test_direct_map.py` models four-/five-level window selection,
physical-width and canonical bounds, byte-range lookup, holes, coalesced-range
requirements, empty plans, aggregate consistency, capacity, overflow, and
ledger corruption. `tools/test_memory_planner.py` also verifies that
non-WB/unsupported conventional descriptors are withheld from the allocator.
`tools/test_cache_policy.py` models effective PAT/MTRR WB proof for each
planned interval. These are Python reference models; they do not execute the
NASM routines.
NASM assembly/link validation, QEMU/OVMF boot testing, and physical hardware
validation remain outstanding.
