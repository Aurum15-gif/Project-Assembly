# PCI Enumeration — Bootstrap Milestone

## Scope

The bootstrap kernel now performs a read-only scan using PCI Configuration
Mechanism #1 through I/O ports `0xCF8` and `0xCFC`. It scans bus numbers 0–255,
device numbers 0–31, and functions 0–7 only when function zero reports the
multifunction bit.

For each present function, it records a fixed 16-byte `PCI_DEVICE_RECORD`:

- Vendor ID and device ID (configuration dword at offset `0x00`).
- Revision, programming interface, subclass, and class (dword at `0x08`).
- Segment, bus, device, function, and header type. Legacy CF8/CFC discovery
  records segment zero; PCIe discovery can retain the MCFG segment identifier.
- An explicit `PCI_DEVICE_FLAG_PRESENT` bit in the 16-bit record flags word.

The assembly and tests use named record fields with compile-time size, segment-offset, and
flags-offset assertions instead of relying on anonymous byte offsets.

The inventory is fixed at 65,536 functions, the maximum BDF population of one
PCI segment (256 buses × 32 devices × 8 functions). If an unexpected additional
record is encountered, `truncated` is set and enumeration stops without
writing outside the record. The 1,048,592-byte `PCI_INFO` structure is reserved
in kernel BSS. The enumerator rejects a null,
misaligned, or wrapping output record before clearing it. Its configuration-read
helper independently rejects bus, device, function, and register-offset values
outside the mechanism-1 encoding before issuing any port I/O.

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
alignment, the 4 KiB function boundary, and physical-end arithmetic. It also
rejects misaligned or wrapping MCFG_INFO storage and requires an exact complete
inventory: no partial/truncated/malformed flags, no rejected entries, and every
source allocation represented in the retained allocation array. The helper
is linked into both kernel outputs but is not called during startup. It does
not establish a virtual mapping or access configuration registers. Legacy
CF8/CFC enumeration remains the only active PCI configuration scan.


## ECAM physical-address-width guard

The UC aperture preflight validates the alignment and non-wrapping extents
of its fixed CPU and cache-policy input records before reading their fields.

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


## PCIe single-function header probe

The read backend exposes a bounded pcie_ecam_read_function_header helper for one caller-selected BDF. It reads vendor/device (0x00), class/revision (0x08), and header/BIST (0x0C) through the verified dword accessor. It returns the three raw dwords in registers, reports NOT_PRESENT for vendor ID 0xFFFF, and propagates authorization or mapping failures without partial results. It does not scan buses, write an inventory record, or acquire the global lock; the caller must already hold that lock with interrupts disabled.

The helper validates the context, fixed input records, registry entry-array extent, and resolver-cookie pointer against its own 40-byte callee-save area before the first push. This prevents caller-provided storage from being overwritten by the probe's register saves.


## PCIe per-device function-presence scan

The next read-only primitive scans one device's function slots and returns an
8-bit presence bitmap. Function zero is probed first; functions 1 through 7 are
read only when the header-type multifunction bit is set. Missing functions do
not fail the scan, while authorization, mapping, or lock failures return an
error with a zero bitmap (no partial result). The caller still chooses which
present functions to turn into inventory records by calling the single-function
header probe. The scan does not walk buses, allocate records, or write PCI
configuration space.
