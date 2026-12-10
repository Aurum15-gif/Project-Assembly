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
