# UEFI Memory-Map Validation for ACPI Tables — Milestone 15

## Purpose

The kernel now checks firmware-provided ACPI physical ranges against the final
UEFI memory map before reading their signatures, lengths, checksums, or AML
payloads. The bootloader supplies the memory-map pointer, byte length, and
runtime descriptor stride in the version-2 boot information block.

`uefi_acpi_range_valid` accepts a nonempty requested range only when the entire
range is contained in one descriptor of type:

- `EfiACPIReclaimMemory` (9), or
- `EfiACPIMemoryNVS` (10).

These are the UEFI memory types designated for ACPI tables loaded at boot.
The UEFI `EFI_MEMORY_DESCRIPTOR` base fields are `Type` at offset 0,
`PhysicalStart` at offset 8, `VirtualStart` at offset 16, `NumberOfPages` at
offset 24, and `Attribute` at offset 32. The helper uses the firmware-provided
descriptor stride, allowing future versions to append fields while retaining
the base layout.

## Bounds and rejection policy

The helper rejects a null or empty map, a map larger than 1 MiB, a descriptor
stride outside 40–4096 bytes or not 8-byte aligned, a map size that is not an
exact multiple of the stride, and zero-length or wrapping target ranges. It checks each candidate
descriptor's page count, page alignment, and physical-end arithmetic before
accepting containment. A range that spans two descriptors is rejected even
when the descriptors are adjacent.

The ACPI discovery path checks the 20-byte legacy RSDP before reading it. For
revision 2 or later, it separately checks the 36-byte fixed prefix before
reading the declared length, then checks the complete declared RSDP range
before calculating the extended checksum. Root and child SDTs are checked for
their 36-byte header before reading the declared length, then for the complete
SDT range before checksumming the table. The FADT parser applies the same
sequence to the DSDT referenced by the FADT. MADT and SSDT consumers receive
pointers already validated by these paths.

`ACPI_FLAG_RSDP_RANGE_REJECTED` reports that the RSDP did not fit the accepted
memory types/ranges. `ACPI_FLAG_TABLE_REJECTED` reports that a root or child
SDT failed validation; that flag can also cover an invalid signature, length,
or checksum, not only memory-map membership.

## Important limits

This is a physical-memory ownership/range check, not a page-table mapper. The
kernel still assumes the accepted physical ranges are accessible through the
firmware's current bootstrap mapping. The memory-map buffer itself is trusted
because the bootloader allocated and populated it before `ExitBootServices`;
this helper does not independently prove that boot-information or map-buffer
pointers are mapped. Before installing new page tables, the kernel must build
explicit mappings for the memory ranges it will retain.

A rejected ACPI pointer is skipped rather than dereferenced. Failure to find a
valid RSDP/root table leaves ACPI discovery unavailable; invalid optional child
tables are ignored while later root entries remain eligible for validation.

## Validation

`tools/test_memory_map.py` exercises a Python reference model for accepted
ACPI Reclaim/NVS ranges, descriptor strides, cross-descriptor rejection,
malformed maps, and arithmetic overflow. Rust tests in
`kernel/rust/src/firmware/uefi.rs` call the exported validator with synthetic
descriptor arrays, including unaligned map storage and padded strides. ACPI
discovery and FADT parsing call this same implementation. The inventory and usable-range planner are implemented in
`kernel/rust/src/firmware/inventory.rs` and `kernel/rust/src/firmware/usable.rs`.

## Specification references

The `EFI_MEMORY_DESCRIPTOR` layout and its 4 KiB page semantics are specified
in the [UEFI Specification, Release 2.10, Boot Services](https://uefi.org/specs/UEFI/2.10/07_Services_Boot_Services.html).
The UEFI overview specifies that ACPI tables loaded at boot may be stored in
`EfiACPIReclaimMemory` or `EfiACPIMemoryNVS`:
[UEFI Specification, Release 2.10, Overview](https://uefi.org/specs/UEFI/2.10/02_Overview.html).
