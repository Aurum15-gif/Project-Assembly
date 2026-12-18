# ACPI Discovery — Bootstrap Milestone

## Scope

The kernel now consumes the ACPI 2.0 RSDP pointer supplied in the version-1
boot information block. The parser validates:

- The eight-byte RSDP signature.
- The legacy 20-byte RSDP checksum.
- The extended RSDP checksum for revision 2 or later, with a declared length
  constrained to 36–4096 bytes.
- The root payload is limited to 256 table pointers in this bootstrap stage.
- The root table's SDT header, length, checksum, and matching `RSDT`/`XSDT`
  signature. XSDT is preferred when its RSDP pointer is nonzero; an absent
  XSDT falls back to the legacy RSDT pointer, including for revision 2+ RSDPs.
- Every non-null child SDT referenced by the root, with each child length
  constrained to 36 bytes–1 MiB and checksum verified.

Valid root entries are scanned for `APIC` (MADT), `MCFG`, `HPET`, `FACP`
(FADT), and `SSDT`. The `ACPI_INFO` record retains up to 32 distinct,
checksum-valid SSDT physical addresses. Duplicate root references are ignored;
additional SSDTs set an explicit truncation flag. A bounded summary is stored
in kernel BSS. When a MADT is found, the separate parser described in
`docs/MADT_TOPOLOGY.md` extracts a bounded CPU / I/O APIC /
interrupt-override / NMI inventory. When an FADT is found, `fadt_parse`
extracts the metadata documented in `docs/FADT_METADATA.md`, validates its
referenced DSDT table, and reports the validated AML payload's address and
length without decoding it.

## Deliberate limits

This is table discovery, not full ACPI support. It does not interpret AML,
initialize APIC interrupt controllers, program FADT-described registers, map
MCFG ECAM apertures, initialize HPET, or invoke ACPI methods. The FADT parser
records selected PM metadata and validates the DSDT SDT envelope against the
same memory map, but AML parsing remains limited to the separate diagnostic
inventory. Memory-map membership is not a virtual mapping: a firmware pointer
can still fault if its physical range is not accessible in the current address
space. Checksums are integrity checks, not proof that table contents are safe.

The bootstrap currently relies on firmware's current physical/virtual mapping
remaining usable after `ExitBootServices`. RSDP and SDT byte ranges are now
checked against ACPI Reclaim/NVS descriptors before dereference, but this does
not establish a virtual mapping. Before the kernel installs its own page tables,
it must explicitly map every retained physical range. Firmware-provided SDTs
remain untrusted data.

## Record layout

`include/acpi_info.inc` defines a 336-byte `ACPI_INFO` record with flags,
revision, root pointer, root length/count, number of checksum-valid child
SDTs, optional pointers to MADT/MCFG/HPET/FADT, and a fixed 32-entry SSDT
address array with count and truncation state. The record is an internal
kernel ABI, not a userspace API.

## Validation still required

- Assemble and link with NASM.
- Run synthetic valid and invalid RSDP/RSDT/XSDT fixtures in a test harness.
  `tools/test_acpi.py` covers root preference, the zero-XSDT RSDT fallback,
  missing root pointers, and both RSDP checksums.
- Boot under OVMF and compare discovered tables against firmware tables.
- Test on the target motherboard and validate every table address against the
  UEFI memory map before relying on it for interrupt or timer setup.

## FADT metadata

The FADT metadata parser, its read-only scope, its 88-byte output record, and
its validation status are documented in `docs/FADT_METADATA.md`. It is not an
ACPI power-management implementation.


The memory-map range validation policy and its limits are documented in
`docs/UEFI_MEMORY_MAP_VALIDATION.md`. The same helper is used for the DSDT
range by `docs/FADT_METADATA.md`.
