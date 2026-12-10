# Implementation Status

## Current milestone — MADT topology discovery integrated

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
7. Bounded MADT parsing for xAPIC/x2APIC processors, I/O APICs, interrupt-source
   overrides, and the optional Local APIC address override.

## Current source milestone history

- Milestone 1: UEFI bootloader and kernel handoff source.
- Milestone 2: GDT and 256-entry IDT foundation.
- Milestone 3: TSS and dedicated IST stacks.
- Milestone 4: bounded COM1 diagnostics.
- Milestone 5: guarded CPUID capability discovery.
- Milestone 6: ACPI table discovery and read-only PCI inventory.
- Milestone 7: MADT processor and interrupt-controller topology inventory.

## Validation performed in this workspace

- `python3 tools/check_source.py` — passed.
- `make check` — passed after Milestone 7 integration.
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


## Milestone 7 — MADT topology parser

**Source integrated:** yes
**Source checks:** passed (`make check`)
**Assembled:** not yet
**Boot-tested in a VM:** not yet
**Tested on target hardware:** not yet

### Implemented in source

1. Bounded validation of MADT signature, 44-byte minimum header, 1 MiB maximum
   table length, pointer arithmetic, and full-table checksum.
2. Parsing of Local APIC processor records (type 0) and x2APIC processor
   records (type 9), preserving ACPI UID, APIC ID, flags, and source type.
3. Parsing of I/O APIC records (type 1), interrupt-source overrides (type 2),
   and 64-bit Local APIC address overrides (type 5).
4. Hard caps of 4,096 subtables, 64 processors, 16 I/O APICs, and 32 interrupt
   overrides; capacity exhaustion is reflected in a truncation flag.
5. Kernel startup integration and a fixed 1,832-byte summary record.

This milestone does not map or initialize APIC hardware, configure interrupt
routing, start additional processors, or enable interrupts.
