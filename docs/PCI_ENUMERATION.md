# PCI Enumeration — Bootstrap Milestone

## Scope

The bootstrap kernel now performs a read-only scan using PCI Configuration
Mechanism #1 through I/O ports `0xCF8` and `0xCFC`. It scans bus numbers 0–255,
device numbers 0–31, and functions 0–7 only when function zero reports the
multifunction bit.

For each present function, it records:

- Vendor ID and device ID (configuration dword at offset `0x00`).
- Revision, programming interface, subclass, and class (dword at `0x08`).
- Bus, device, function, and header type.

The inventory is fixed at 128 functions. If more are present, `truncated` is
set and enumeration stops without writing outside the record. The 2,064-byte
`PCI_INFO` structure is reserved in kernel BSS.

## Safety boundaries

The enumerator does not write BARs, enable PCI bus mastering, alter command or
status registers, configure bridges, route interrupts, map device MMIO, or
initialize drivers. It is an inventory pass only. The current implementation
assumes the processor is executing at ring 0 and that legacy configuration
mechanism #1 is available. It does not yet use ACPI MCFG/PCIe ECAM or access
extended configuration space beyond the first 256 bytes.

A future PCI manager must coordinate concurrent configuration access, discover
bridge topology, parse BAR sizes without leaving devices changed, map MMIO
safely, and assign resource ownership before individual drivers are enabled.

## Validation still required

- Assemble and link with NASM.
- Run under QEMU and compare the inventory with QEMU's configured PCI devices.
- Verify all devices and bridges on the target motherboard against a trusted
  hardware inventory.
- Validate behavior on systems where legacy mechanism #1 is unavailable or
  restricted before treating the scan as a universal PCI implementation.


## PCIe ECAM metadata discovery

ACPI root discovery also retains the checksum-validated MCFG table address.
The kernel now runs a separate bounded MCFG parser that checks the 44-byte
fixed envelope, table checksum, allocation-record stride, 1 MiB ECAM base
alignment, inclusive bus ranges, reserved fields, end-address overflow, and
both physical-window and same-segment bus-number overlap. It retains up to 32
valid allocations and reports rejected/truncated entries explicitly.

This is not yet PCIe configuration-space access. The parser does not map ECAM
physical windows, dereference them, or write PCI configuration registers. A
future ECAM backend must first establish a verified UC mapping and coordinate
resource ownership before using these windows. Legacy CF8/CFC enumeration
remains the only active PCI scan in this milestone.


## PCIe ECAM address calculation

The kernel now includes a non-I/O helper that converts a BDF/register request
to a physical ECAM address using the validated MCFG allocation inventory. It
checks segment and bus membership, device/function limits, dword register
alignment, the 4 KiB function boundary, and physical-end arithmetic. The helper
is linked into both kernel outputs but is not called during startup. It does
not establish a virtual mapping or access configuration registers. Legacy
CF8/CFC enumeration remains the only active PCI configuration scan.


## ECAM physical-address-width guard

A separate validator now checks ECAM candidate physical addresses against the
CPU `MAXPHYADDR` recorded by the existing CPUID discovery record. It fails
closed when the required extended CPUID leaf is absent, the reported width is
outside 36–52 bits, or the candidate is outside `[0, 2^MAXPHYADDR)`. This is
still only numeric validation. The ECAM mapping backend and PCIe configuration
access remain disabled; the caller must also prove UC mapping and resource
ownership before any future MMIO access.

## PCIe ECAM UC aperture preflight — Milestone 63

A read-only preflight now validates one MCFG allocation as a complete physical
aperture against CPUID `MAXPHYADDR` and the captured PAT/MTRR state. It requires
PAT entry 3 to be UC and the live CR0 paging/cache mode to remain consistent
with the cache-policy snapshot. PWT=1, PCD=1, PAT=0 is the designated mapping
selector in the current generic paging planner.

This is not a resource manager or mapper. No MMIO mapping is installed, no
ECAM pointer is dereferenced, and no PCI configuration register is accessed.
The next stage must add explicit physical-resource ownership (including a
check that no conflicting WB normal-RAM alias exists), install the mapping
only in a controlled inactive address space, then independently verify every
resulting translation and cache selector before any ECAM read.


## Complete-inventory requirement for ECAM address calculation

The arithmetic helper now rejects MCFG summaries that are partial, truncated,
malformed, or internally inconsistent. It also validates the fixed inventory
pointer alignment and rejects a wrapping fixed inventory extent before reading
fields. Address calculation therefore cannot silently select an aperture from
an incomplete allocation ledger. This remains arithmetic-only and does not
enable ECAM mapping or configuration-space access.


## Complete MCFG inventory for ECAM preflights

Both ECAM address calculation and the UC-aperture preflight now require the
same complete MCFG ledger: exactly the table-valid and has-allocations flags,
accepted-entry count equal to the source-entry count, and zero rejected
entries. Partial or truncated MCFG data is not sufficient evidence for
selecting or authorizing an aperture, even when the retained allocation record
is individually well-formed. The resource-ownership transaction applies the
same complete-inventory rule before it can claim an aperture.
