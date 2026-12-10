# FADT Metadata Discovery

## Scope

Milestone 9 introduced a read-only parser for the Fixed ACPI Description Table
(`FACP`). It accepts a firmware physical pointer and fills a fixed 88-byte
`FADT_INFO` record. It does not access ACPI I/O ports, MMIO registers, the
Firmware ACPI Control Structure (FACS), or AML methods.

The parser validates the `FACP` signature, requires the table to extend through
the FADT Flags field (116 bytes), limits the table to 1 MiB, rejects pointer
addition overflow, and verifies the checksum of the complete table before
reading its fields.

## Captured metadata

- FADT revision and minor version (when the field is present).
- Raw FADT Flags, including `HW_REDUCED_ACPI` (bit 20).
- SCI interrupt number.
- Legacy PM1a/PM1b event and control block addresses, PM timer block address,
  and the corresponding PM1 event, PM1 control, and PM timer lengths.
- Extended `X_PM_TMR_BLK` Generic Address Structure (GAS), when the complete
  field exists and its address is nonzero.
- DSDT pointer, preferring nonzero `X_DSDT` over the legacy 32-bit pointer.
  The referenced DSDT must have a valid `DSDT` signature, bounded length, no
  pointer-end overflow, and a valid SDT checksum before `DSDT_VALID` is set.
  For a valid DSDT, the record also exposes the AML payload address (immediately
  after the 36-byte SDT header), total DSDT length, and AML payload length.
- FACS pointer, preferring nonzero `X_FirmwareCtrl` over the legacy pointer.
  The pointer remains opaque; FACS has a distinct format and is not checked as
  an SDT.

When `HW_REDUCED_ACPI` is set, the legacy fixed hardware register block fields
are informational only and must not be used as a hardware programming
interface. This milestone records them for diagnostics but never accesses
them. Capturing a GAS does not establish that the address is mapped, safe, or
ready for use.

## ABI

`include/fadt_info.inc` defines an 88-byte `FADT_INFO` record. Its `flags` field
contains parser results (`VALID`, `HW_REDUCED`, `DSDT_VALID`, and
`PM_TIMER_GAS`). The distinct `fadt_flags` field retains the raw 32-bit flags
from the firmware table. All addresses are firmware physical addresses and
remain subject to the current bootstrap identity-mapping assumption.

## Validation status and remaining work

Source checks verify parser integration, table bounds, checksum/DSDT validation,
record size, build inclusion, and absence of hardware I/O instructions. These
checks do not execute the assembly parser. NASM assembly, synthetic binary
fixture tests, OVMF/QEMU boot, and target hardware comparison remain required.

The DSDT payload range is a descriptor only. The parser does not interpret AML,
validate AML opcodes or package lengths, validate or use FACS, derive
sleep-state packages, set ACPI enable, program fixed registers, or enter a
power state. SSDT root-table inventory is documented in
`docs/ACPI_DISCOVERY.md`; those tables are checksum-validated but their AML
payloads are not interpreted.

## Specification reference

The field offsets and `HW_REDUCED_ACPI` semantics follow the UEFI-hosted
[ACPI Specification, Release 6.5, section 5.2.9 and Table 5.9](https://uefi.org/specs/ACPI/6.5/05_ACPI_Software_Programming_Model.html).
