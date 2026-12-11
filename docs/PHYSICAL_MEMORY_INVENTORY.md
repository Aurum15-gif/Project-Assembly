# Physical-memory inventory — Milestone 16

## Purpose

The kernel now creates a bounded, read-only snapshot of the UEFI physical
memory map immediately after validating the version-2 boot information block.
This replaces the former permissive loop that only summed conventional-memory
page counts.

The inventory retains each accepted descriptor's original EFI memory type,
physical base, byte length, and attributes. It classifies
`EfiConventionalMemory` (type 7) as a *candidate* range for a future allocator.
Every other type is reserved from general allocation in this model. Unknown
future EFI types are therefore conservative: they are retained but treated as
reserved.

## Descriptor processing

`memory_map_inventory` validates the map as a whole before traversal:

- The map pointer is non-null and 8-byte aligned, and the descriptor version is
at least version 1 (later versions may append fields while retaining the base
layout).
- The map size is nonzero and no larger than 1 MiB.
- The descriptor stride is 40–4096 bytes and 8-byte aligned.
- The map size is an exact multiple of the descriptor stride.
- Map-end and output-array pointer arithmetic must not wrap.

Each descriptor is then validated independently. Zero or oversized page counts,
non-page-aligned physical starts, and physical-end overflow cause that entry to
be rejected and the summary marked partial. A malformed individual entry does
not discard valid neighboring descriptors.

The map summary totals conventional, non-conventional/reserved, unusable, and
MMIO descriptor lengths; counts valid/rejected descriptors; records the highest
physical end; and marks runtime,
ACPI, persistent, unaccepted, unusable, and MMIO classifications in each stored
range. It also marks conventional ranges as `MAP_INELIGIBLE` when they do not
advertise WB capability or carry memory attributes incompatible with ordinary
writable RAM. This attribute check is only an eligibility filter and does not
prove a future mapping's effective PAT/MTRR cache mode. Aggregate byte counters
saturate at `UINT64_MAX` and set a counter-overflow
flag instead of wrapping. The cache-attribute filter uses scratch registers
without modifying the preserved `PhysicalStart`; raw base, length, and attribute
fields are retained exactly for every stored descriptor.

## Bounded ABI

`include/memory_info.inc` defines three fixed records:

| Record | Size | Purpose |
|---|---:|---|
| `MEMORY_MAP_INFO` | 104 bytes | Counts, totals, flags, and array metadata |
| `MEMORY_RANGE` | 32 bytes | Original EFI type, classification flags, base, length, attributes |
| `MEMORY_RESERVATION` | 24 bytes | Explicit boot-owned range and reservation kind |

At most 512 descriptor details are retained. The summary still counts and totals
all valid descriptors beyond that limit; `truncated_count` and the partial /
truncated flags report omitted detail records. The source descriptor order is
preserved. The non-conventional total includes MMIO and other firmware resource
ranges, so it is not an installed-DRAM measurement. Ranges are not sorted,
merged, deduplicated, or checked for overlap.

## Explicit reservations

Four overlays are recorded separately from the firmware descriptors:

1. The kernel image's complete in-memory footprint, including BSS.
2. The boot information block, using its declared size.
3. The complete 1 MiB UEFI memory-map buffer allocation.
4. The GOP framebuffer range.

These records are not assumed to be disjoint from the descriptor inventory.
A future allocator must page-round and subtract every explicit reservation from
any candidate range before making pages available. This milestone does not
perform that subtraction and does not allocate memory.

## Safety boundaries

This module is inventory-only. It does not:

- Allocate or free physical pages.
- Change CR0, CR3, CR4, EFER, page tables, or TLB state.
- Install new virtual mappings or verify that all described ranges are mapped.
- Reclaim ACPI or boot-services memory.
- Start additional processors or enable interrupts.

The kernel continues to rely on the firmware's current bootstrap mapping. The
boot information pointer and the UEFI map buffer are loader-produced inputs;
this module validates their metadata and arithmetic but does not independently
prove their active virtual mappings. The existing ACPI-specific validator
continues to restrict firmware table reads to ACPI Reclaim/NVS descriptors.

## Validation

`tools/test_memory_inventory.py` exercises a Python reference model for:

- Conventional versus reserved classification and the known EFI type flags.
- Runtime attributes and extended descriptor strides.
- Per-entry rejection, map metadata rejection, and physical-end overflow.
- Bounded detail storage while aggregate counts continue.
- Aggregate-counter saturation.
- The four explicit boot reservation overlays and malformed reservation input.

`tools/check_source.py` verifies the fixed ABI sizes/layout, startup integration,
build inclusion, bounded capacities, and the no-allocation/no-mapping contract.
These tests do not execute the NASM routine. Assembly, linking, QEMU/OVMF boot,
and physical hardware validation remain outstanding while NASM and the UEFI
VM toolchain are unavailable in the current workspace.
