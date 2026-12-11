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


## ECAM address calculation — Milestone 61

A separate `pcie_ecam_calculate_address` routine accepts a validated MCFG
inventory plus segment, bus, device, function, and dword register offset. It
finds the matching allocation and calculates the physical configuration-space
address using the ECAM layout:

```text
base + ((bus - start_bus) << 20) + (device << 15)
     + (function << 12) + register_offset
```

The routine rejects absent/invalid inventories, out-of-range BDF values,
register offsets outside the 4 KiB function space, unaligned dword offsets,
invalid allocation bounds, and arithmetic overflow. It returns zero for
invalid requests. The helper does not map or dereference the resulting
physical address and is not called by startup.

The next ECAM milestone must establish a verified uncached mapping, check the
CPU physical-address width, provide a safe MMIO access backend, and coordinate
resource ownership before this calculation can be used for hardware access.
The Python tests are a reference model and static source contract; they do not
execute the NASM routine.


## CPU physical-address-width validation — Milestone 62

`pcie_ecam_validate_physical_address` accepts a read-only `CPU_INFO` pointer
and a candidate 64-bit physical address. It requires that the CPU snapshot
reports extended CPUID leaf `0x80000008`, then accepts only the supported
36–52-bit `MAXPHYADDR` range. A candidate is valid only when it is less than
`2^MAXPHYADDR`; the limit is exclusive. The helper does not re-run CPUID and
does not infer physical width from paging mode.

This check is separate from `pcie_ecam_calculate_address`. Any future ECAM
backend must validate each calculated address before mapping or access, then
independently establish a suitable UC mapping and resource ownership. This
milestone does not map or access ECAM, modify PCI state, or activate paging.
