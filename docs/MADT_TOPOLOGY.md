# MADT Topology Discovery — Bootstrap Milestone

## Scope

The kernel now parses a checksum-valid ACPI Multiple APIC Description Table
(MADT) into a fixed-size internal record. It recognizes and copies:

- Type 0 Local APIC processor entries (8-byte minimum).
- Type 1 I/O APIC entries (12-byte minimum).
- Type 2 interrupt-source overrides (10-byte minimum).
- Type 5 64-bit Local APIC address overrides (12-byte minimum).
- Type 9 x2APIC processor entries (16-byte minimum).

The fixed MADT header supplies the default 32-bit Local APIC physical address
and the PCAT compatibility flag. A type 5 address override replaces the default
address when present.

## Bounds and failure handling

The parser independently checks the `APIC` signature, the declared table length
(44 bytes through 1 MiB), pointer arithmetic, the complete table checksum, the
minimum extent of every subtable, and every subtable's end pointer. It processes
at most 4,096 entries. The fixed output capacities are 64 processors, 16 I/O
APICs, and 32 interrupt-source overrides. Capacity exhaustion sets the
`MADT_FLAG_TRUNCATED` bit without writing past the record. Malformed input
returns a nonzero status and does not set the valid flag.

The 1,832-byte `MADT_INFO` record is reserved in kernel BSS. Processor entries
preserve ACPI UID, APIC ID, flags (including enabled and online-capable bits),
and source entry type. I/O APIC entries preserve ID, MMIO physical address,
and GSI base. Override entries preserve bus, source IRQ, GSI, and polarity /
trigger flags.

## Deliberate limits

This is topology discovery only. It does not map the Local APIC or I/O APIC
MMIO regions, read APIC version registers, program redirection entries, route
interrupts, apply interrupt-source overrides, enable xAPIC/x2APIC mode, or start
application processors. NMI source, Local APIC NMI, and x2APIC NMI records are
currently skipped and included in `ignored_count`; unknown record types are
also skipped. The parser must not be treated as proof that firmware-provided
physical addresses are mapped or safe to access.

The current bootstrap assumes firmware physical addresses are dereferenceable
under the active identity mapping. A later physical-memory manager must validate
and map these ranges before the kernel uses them after installing its own page
tables.

## Validation still required

- Assemble and link with NASM.
- Test synthetic MADTs containing type 0, 1, 2, 5, and 9 records.
- Test zero-length, undersized, overrun, checksum-invalid, and over-capacity
  entries in a controlled parser harness.
- Boot under OVMF and compare the parsed inventory against the firmware MADT.
- Verify APIC IDs and I/O APIC GSIs on the target motherboard before any
  interrupt-controller initialization is attempted.
