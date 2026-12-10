# Implementation Status

## Current milestone — ACPI and PCI discovery integrated

Source additions for this milestone:

1. A 72-byte `ACPI_INFO` record with explicit flags and pointers for the RSDP,
   RSDT/XSDT, MADT, MCFG, HPET, and FADT.
2. RSDP signature and checksum validation, including bounded extended checksum
   handling for ACPI revision 2 or later.
3. Bounded SDT header, length, signature, and checksum validation for the root
   and child tables.
4. Read-only PCI Configuration Mechanism #1 scanning over buses 0–255,
   devices 0–31, and functions selected using the multifunction header bit.
   ACPI root traversal is capped at 256 table pointers.
5. A fixed 128-function inventory with an explicit truncation indicator.
6. Kernel startup integration, BSS records, build-script integration, and
   dedicated implementation/limitations documentation.

## Current source milestone history

- Milestone 1: UEFI bootloader and kernel handoff source.
- Milestone 2: GDT and 256-entry IDT foundation.
- Milestone 3: TSS and dedicated IST stacks.
- Milestone 4: bounded COM1 diagnostics.
- Milestone 5: guarded CPUID capability discovery.
- Milestone 6: ACPI table discovery and read-only PCI inventory.

## Validation performed in this workspace

- `python3 tools/check_source.py` — passed.
- `make check` — passed (source checks, Python bytecode compilation, shell
  syntax checks).
- `bash -n build.sh tools/run_qemu.sh` — passed.
- The checks are source-structure checks only. They do not assemble or execute
  NASM source.

## Build and boot blockers

- NASM is not installed in this workspace. The prior package-index attempt
  failed because DNS resolution for the configured Debian mirrors was
  unavailable. The real bootloader and kernel have therefore not been
  assembled or linked.
- QEMU and OVMF are not available here, so virtual UEFI boot testing has not
  occurred.
- No physical hardware test has occurred. Do not use this source to boot the
  target PC or write it to the SSD.

## Important technical limitations

- The kernel still executes under the firmware's existing paging context and
  assumes the relevant UEFI physical addresses remain directly accessible.
  ACPI pointers must be checked against the memory map and mapped explicitly
  before the kernel introduces its own page tables.
- ACPI support is limited to root-table discovery and checksum validation. It
  does not interpret AML, parse MADT interrupt-controller entries, or initialize
  HPET, APIC, or PCIe ECAM.
- PCI support is an inventory scan using legacy configuration mechanism #1.
  It does not use MCFG/ECAM, configure bridges, assign resources, map BARs,
  enable bus mastering, route interrupts, or initialize devices.
- PCI enumeration is bounded to 128 recorded functions; overflow is reported
  through the `truncated` field.
- Hardware interrupts remain disabled. APIC/x2APIC routing, SMP startup, and
  per-processor TSS/IST state are not implemented.
- The source still has not passed a complete NASM compile/link, a UEFI VM boot,
  or a physical hardware test. Passing structural checks is not evidence of a
  bootable OS.
