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

## UC aperture-policy preflight — Milestone 63

`pcie_ecam_validate_uc_aperture` binds one retained MCFG allocation to the
CPU's `MAXPHYADDR` and the current PAT/MTRR cache-policy snapshot. It validates
the inventory flags/count, selected allocation index, nonzero 1 MiB-aligned
base, ordered inclusive bus range, reserved field, and complete half-open
physical interval. Both the first and last physical byte must fit the CPU's
CPUID-reported physical-address width, and the CPU width must match the width
captured with the paging/cache-policy snapshot.

`cache_policy_range_is_uc` then requires a nonempty page-aligned interval,
a valid capture whose relevant CR0 paging/cache-mode bits remain unchanged,
PAT entry zero still equal to WB, and PAT entry three equal to UC. The existing
paging mapper's PWT=1, PCD=1, PAT=0 selector chooses PAT index three for both
4-KiB and 2-MiB leaves. A PAT UC entry is the required effective-type override;
this proof does not rely on the MTRR default/variable type resolving to UC.

This is still preflight only. It does not claim or reserve the physical window,
install page-table entries, inspect the completed mapping, create an MMIO
pointer, or read/write PCI configuration space. Before access can be enabled,
a separate resource-ownership policy must prove the aperture is device MMIO
and is not exposed through a conflicting normal-RAM/WB alias, a mapping
transaction must use the UC selector and an inactive kernel-owned root, and
the resulting translations/cache attributes must be independently walked and
verified. The proof also relies on MTRRs remaining unchanged since capture;
any MTRR change requires recapture. No ECAM backend is called during startup.

The Python reference/source-contract suite covers PAT[3], PAT0 consistency,
CR0 cache mode, MCFG bounds, CPU/cache width agreement, complete aperture
limits, malformed metadata, and out-of-range allocation indices. It does not
execute the NASM routines. Native assembly/link and QEMU/OVMF validation remain
required.

## UEFI MMIO ownership preflight — Milestone 64

`pcie_ecam_validate_resource_ownership` performs a read-only cross-check between
one retained MCFG allocation and the complete UEFI physical-memory inventory.
It requires both inventories to be complete (no partial, truncated, rejected,
or overflow state), verifies the fixed array bounds and all four explicit boot
reservations, and rejects malformed range metadata or arithmetic overflow.

The entire ECAM half-open interval must be contained by exactly one
`EFI_MEMORY_MAPPED_IO` descriptor. That descriptor must carry the inventory's
MMIO/reserved classifications and advertise `EFI_MEMORY_UC` without
`EFI_MEMORY_WB`. Any other descriptor that intersects even one byte of the
aperture is rejected, including conventional RAM or a second overlapping MMIO
descriptor. Adjacent MMIO descriptors are not merged to claim ownership. The
aperture must also be disjoint from the kernel, boot-info, memory-map-buffer,
and framebuffer reservations.

This is a firmware-memory-map provenance and alias-conflict gate, not a live
PCI resource allocator. It does not reserve the range, examine PCI host-bridge
resource windows, prove that firmware's descriptor data is truthful, install
or inspect a page-table mapping, or dereference ECAM. A later backend must
still combine this result with the MAXPHYADDR/PAT[3]=UC preflight, serialize
resource claims, install the mapping in a controlled inactive root, and verify
the final translations before any ECAM read is permitted. The function is not
called during startup.

The 32-case Python reference/source-contract suite covers a complete single
MMIO owner, containment and half-open boundaries, missing or partial ledgers,
RAM and duplicate-descriptor aliases, split ownership, UC/WB attributes,
explicit reservation conflicts, malformed intervals, and MCFG/index damage.
It does not execute the NASM function. Native assembly/link and QEMU/OVMF boot
remain required before treating the assembly behavior as verified.
