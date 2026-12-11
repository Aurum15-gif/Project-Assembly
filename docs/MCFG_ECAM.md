# ACPI MCFG / PCIe ECAM inventory — Milestone 60

## Purpose

ACPI root discovery retains the address of the validated MCFG table. The new
`mcfg_parse` routine converts its allocation records into a bounded kernel
summary so later PCIe configuration-space work has validated segment and bus
window metadata.

## Table and record validation

The parser checks:

- `MCFG` signature, a minimum 44-byte fixed table size, a 1 MiB maximum, and
  non-wrapping table-end arithmetic;
- the complete ACPI checksum and zero-valued 64-bit fixed reserved field;
- a payload length divisible by the 16-byte allocation-record size;
- nonzero ECAM base addresses aligned to 1 MiB;
- inclusive start/end bus bounds with `start <= end`;
- zero-valued per-allocation reserved fields;
- non-wrapping physical aperture end calculations;
- no physical aperture overlap, even across different PCI segment groups;
- no overlapping bus-number intervals within the same segment group.

Up to 32 valid records are retained. Invalid individual records increment a
rejected counter and set a partial flag; later records continue to be checked.
Valid records beyond capacity set explicit partial/truncated flags. A malformed
table envelope or checksum sets the malformed flag and returns failure.

## Safety boundary

This milestone only inventories metadata. It does **not** map ECAM memory,
dereference an ECAM aperture, read PCIe configuration space, probe or size BARs,
change command registers, enable bus mastering, or initialize devices. The
existing legacy CF8/CFC scan remains the only active PCI configuration-space
scan. Before ECAM access can be enabled, a separate backend must prove an
appropriate UC MMIO mapping, address-width constraints, and resource ownership.

The Python tests exercise a byte-oriented reference model and static source
contracts. They do not execute the NASM routine. Native assembly/link, QEMU /
OVMF boot, and target-hardware validation are still required.
