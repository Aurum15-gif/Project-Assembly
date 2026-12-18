# MADT Topology Discovery — Bootstrap Milestone

## Scope

The kernel parses a checksum-valid ACPI Multiple APIC Description Table
(MADT) into a fixed-size internal record. It recognizes and copies:

- Type 0 Local APIC processor entries (8-byte minimum).
- Type 1 I/O APIC entries (12-byte minimum).
- Type 2 interrupt-source overrides (10-byte minimum).
- Type 3 NMI source entries (8-byte minimum).
- Type 4 Local APIC NMI entries (6-byte minimum).
- Type 5 64-bit Local APIC address overrides (12-byte minimum).
- Type 9 x2APIC processor entries (16-byte minimum).
- Type 10 x2APIC NMI entries (12-byte minimum).

The fixed MADT header supplies the default 32-bit Local APIC physical address
and the PCAT compatibility flag; all other header flag bits must be zero. A type 5
address override replaces the default address when present.

## Bounds and failure handling

The parser independently checks the `APIC` signature, the declared table length
(44 bytes through 1 MiB), pointer arithmetic, the complete table checksum, the
minimum extent of every subtable, every subtable's end pointer, and reserved
field / flag encodings. Defined reserved bytes and bits must be zero; interrupt
polarity and trigger encodings and LINT indices are validated. It processes
at most 4,096 entries. The fixed output capacities are 64 processors, 16 I/O
APICs, 32 interrupt-source overrides, and 64 NMI records. Capacity exhaustion
sets the `MADT_FLAG_TRUNCATED` bit without writing past the record. Malformed
input returns a nonzero status and does not set the valid flag.

The 2,856-byte `MADT_INFO` record is reserved in kernel BSS. Processor entries
preserve ACPI UID, APIC ID, flags (including enabled and online-capable bits),
and source entry type. I/O APIC entries preserve ID, MMIO physical address,
and GSI base. Override entries preserve bus, source IRQ, GSI, and polarity /
trigger flags.

NMI records begin at byte offset 1,832 in `MADT_INFO` and use a fixed 16-byte
normalized representation:

| Byte offset | Size | Field |
|---:|---:|---|
| 0 | 4 | Source MADT record type (3, 4, or 10) |
| 4 | 4 | Processor UID, or `0xFFFFFFFF` when not applicable / all processors |
| 8 | 4 | GSI, or `0xFFFFFFFF` when not applicable |
| 12 | 2 | Polarity / trigger flags |
| 14 | 1 | LINT input, or `0xFF` when not applicable |
| 15 | 1 | Reserved, zeroed |

A type 4 processor UID of `0xFF` (all processors) is normalized to
`0xFFFFFFFF`. The NMI record count is stored at byte offset 32 of `MADT_INFO`.

## Deliberate limits

This is topology discovery only. It does not map the Local APIC or I/O APIC
MMIO regions, read APIC version registers, program redirection entries, route
interrupts, apply interrupt-source overrides, configure NMI delivery, enable
xAPIC/x2APIC mode, or start application processors. Milestone 74 adds a
separate read-only BSP APIC mode/base/ID cross-check and an INIT/SIPI command
template; neither operation configures an APIC or sends an IPI. See
`docs/APIC_DISCOVERY.md`. Unknown MADT record types are skipped and counted in
`ignored_count`. The parser must not be treated as proof that firmware-provided
physical addresses are mapped or safe to access.

The current bootstrap assumes firmware physical addresses are dereferenceable
under the active identity mapping. A later physical-memory manager must validate
and map these ranges before the kernel uses them after installing its own page
tables.

## Validation still required

- Assemble and link with NASM.
- Test synthetic MADTs containing type 0, 1, 2, 3, 4, 5, 9, and 10 records.
- Test zero-length, undersized, overrun, checksum-invalid, and over-capacity
  entries in a controlled parser harness.
- Boot under OVMF and compare the parsed inventory against the firmware MADT.
- Verify APIC IDs, I/O APIC GSIs, and NMI entries on the target motherboard
  before any interrupt-controller initialization is attempted.
