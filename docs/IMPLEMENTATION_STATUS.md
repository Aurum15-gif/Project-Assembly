# Implementation Status

## Current milestone — bounded AML namespace inventory (Milestone 13)

Source additions for this milestone:

1. A 336-byte `ACPI_INFO` record with explicit flags and pointers for the RSDP,
   RSDT/XSDT, MADT, MCFG, HPET, and FADT, plus a bounded 32-entry SSDT list.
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
7. Bounded MADT parsing for xAPIC/x2APIC processors, I/O APICs,
   interrupt-source overrides, NMI records, and the optional Local APIC address
   override.
8. Bounded FADT metadata parsing with whole-table checksum validation,
   HW-reduced flag capture, legacy PM block metadata, extended PM-timer GAS,
   FACS address retention, and DSDT signature/length/checksum validation.
9. Distinct, checksum-valid SSDT table inventory, plus a validated DSDT AML
   payload address/length descriptor; generic SDT and RSDP end-pointer checks.
10. Isolated AML PkgLength decoding for all four encoded widths, with strict
    enclosing-range, field-width, minimum-size, and pointer-overflow checks.
11. Bounded AML package-term inventory and NameString parsing for selected AML
    package forms.
12. Recursive namespace inventory for Scope/Device/Processor/PowerResource/
    ThermalZone containers, Alias/External declarations, and scalar Name data.
    Method bodies remain opaque; the walker caps traversal at 256 terms and
    16 namespace levels.

## Current source milestone history

- Milestone 1: UEFI bootloader and kernel handoff source.
- Milestone 2: GDT and 256-entry IDT foundation.
- Milestone 3: TSS and dedicated IST stacks.
- Milestone 4: bounded COM1 diagnostics.
- Milestone 5: guarded CPUID capability discovery.
- Milestone 6: ACPI table discovery and read-only PCI inventory.
- Milestone 7: MADT processor and interrupt-controller topology inventory.
- Milestone 8: MADT NMI-source and processor-local NMI inventory.
- Milestone 9: FADT metadata discovery and DSDT SDT-envelope validation.
- Milestone 10: bounded SSDT inventory and DSDT AML payload range discovery.
- Milestone 11: bounded AML PkgLength decoder foundation; no opcode evaluation.
- Milestone 12: bounded AML package-term inventory and NameString parser.
- Milestone 13: bounded AML namespace inventory with nested containers and
  selected non-package namespace terms; no method execution.

## Validation performed in this workspace

- `python3 tools/check_source.py` — passed for Milestone 13.
- `make check` — passed for Milestone 13 (source checks, AML reference vectors,
  Python bytecode compilation, shell syntax checks, and 64-byte namespace ABI
  layout calculation).
- `git diff --check` — passed for Milestone 13.
- `tools/test_aml_pkglen.py`, `tools/test_aml_walker.py`, and
  `tools/test_aml_namespace.py` — Python reference tests pass; they do not
  execute NASM.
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
- ACPI support includes root-table discovery, bounded MADT topology extraction,
  selected read-only FADT metadata parsing, and bounded AML PkgLength,
  NameString, package-term, and namespace-inventory helpers. The namespace
  inventory descends into selected namespace containers, skips Method bodies,
  and supports only simple scalar Name initializers. It is not invoked at
  startup and stops at unsupported terms. It does not build a complete
  namespace, evaluate AML,
  initialize HPET or APIC hardware, program ACPI power registers, or map PCIe
  ECAM apertures. Only the MADT record types listed in `docs/MADT_TOPOLOGY.md`
  are decoded; unknown records are skipped.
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


## Milestone 8 — extended MADT topology parser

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
   NMI source (type 3), Local APIC NMI (type 4), and x2APIC NMI (type 10).
4. Parsing of 64-bit Local APIC address overrides (type 5).
5. Hard caps of 4,096 subtables, 64 processors, 16 I/O APICs, 32 interrupt
   overrides, and 64 NMI records; capacity exhaustion sets a truncation flag.
6. Kernel startup integration and a fixed 2,856-byte summary record.

This milestone does not map or initialize APIC hardware, configure interrupt
routing or NMI delivery, start additional processors, or enable interrupts.


## Milestone 9 — read-only FADT metadata parser

**Source integrated:** yes
**Source checks:** passed in subsequent `make check`
**Assembled:** not yet
**Boot-tested in a VM:** not yet
**Tested on target hardware:** not yet

### Implemented in source

1. FADT signature, minimum/maximum length, pointer-end overflow, and complete
   checksum validation.
2. Capture of FADT revision, minor version, raw flags, `HW_REDUCED_ACPI`, SCI
   interrupt, and selected legacy PM register block addresses and lengths.
3. Capture of the extended PM-timer Generic Address Structure when present.
4. Selection of nonzero extended DSDT/FACS pointers ahead of legacy pointers.
5. Independent DSDT signature, length, pointer-end, and checksum validation.
6. Kernel startup integration, a fixed 72-byte output record, build integration,
   and dedicated documentation. The record was extended in Milestone 10 with
   validated DSDT AML payload bounds.

This milestone does not access ACPI hardware registers, use FACS, interpret AML,
initialize power-management hardware, or enter sleep/reboot/shutdown states.

## Milestone 10 — bounded SSDT inventory and DSDT AML range discovery

**Source integrated:** yes
**Source checks:** passed (`make check`)
**Assembled:** not yet
**Boot-tested in a VM:** not yet
**Tested on target hardware:** not yet

### Implemented in source

1. ACPI root discovery retains up to 32 distinct checksum-valid SSDT pointers.
2. Duplicate SSDT references are ignored; capacity exhaustion is explicitly
   reported through count, truncation state, and flags.
3. Generic SDT validation rejects pointer-end overflow before checksumming.
4. Both legacy and extended RSDP checksum ranges receive end-pointer checks.
5. A valid DSDT now exposes a bounded AML payload address and byte length in
   the expanded 88-byte `FADT_INFO` record.
6. `ACPI_INFO` has an expanded, compile-time-constrained 336-byte layout.

No AML namespace construction, method evaluation, or device initialization
is performed. SSDT and DSDT AML remain opaque byte streams to kernel startup.


## Milestone 11 — bounded AML PkgLength decoder foundation

**Source integrated into build:** yes
**Python reference vectors:** passed (12 valid cases, 9 invalid cases)
**Assembly source checks:** passed in subsequent `make check`
**Assembled:** not yet
**Boot-tested in a VM:** not yet
**Tested on target hardware:** not yet

### Implemented in source

1. Added `aml_decode_pkg_length`, a read-only NASM helper for AML's 1–4 byte
   package-length encoding.
2. It bounds the continuation bytes before reading them and enforces that the
   encoded total length includes at least its own field.
3. It checks start/end pointer arithmetic and requires the complete package to
   fit in the caller-supplied AML byte range.
4. The helper returns the total package length, encoded-field width, payload
   start, and exclusive package end, or a carry-flag error with zero outputs.
5. Added a Python reference-vector test covering encoding boundaries, maximum
   28-bit length, nonzero offsets, truncation, invalid lengths, and overruns.

This milestone does not walk AML opcodes, build a namespace, evaluate methods,
execute firmware code, or initialize devices. The helper is linked but not
called from kernel startup. The Python tests do not execute the NASM routine.


## Milestone 12 — bounded AML package-term inventory

**Source integrated into build:** yes
**Python reference tests:** passed
**Assembly source checks:** passed (`make check`)
**Assembled:** not yet
**Boot-tested in a VM:** not yet
**Tested on target hardware:** not yet

### Implemented in source

1. Hardened multi-byte PkgLength decoding by rejecting nonzero reserved lead
   bits, in addition to the existing length and enclosing-range checks.
2. Added bounded NameString parsing for root/parent prefixes, NullName,
   NameSeg, DualNamePrefix, and MultiNamePrefix, including character validation.
3. Added a non-executing package-term inventory for Scope, Method, Device,
   Processor, PowerResource, and ThermalZone package forms.
4. Validates each package length and name; validates the fixed MethodFlags,
   Processor, and PowerResource header bytes; skips each recognized package
   atomically without interpreting its body.
5. Adds a 32-byte AML_WALK_INFO summary and a hard cap of 256 top-level terms.
6. Unknown top-level opcodes stop the pass with an explicit unsupported status;
   the walker does not guess operand lengths or scan arbitrary bytes. Package
   bodies are not recursively traversed.
7. Adds Python reference-model tests for supported forms, NameString variants,
   malformed records, unsupported opcodes, and term-count limits.

The parser is linked into the kernel object list but is not invoked at startup.
The Python tests do not execute the NASM routines. NASM compilation, helper-level
execution tests, fuzzing, UEFI VM boot testing, and physical hardware testing
remain outstanding.

## Milestone 13 — bounded AML namespace inventory

**Source integrated into build:** yes
**Python reference tests:** passed
**Assembly source checks and ABI layout calculation:** passed (`make check`)
**Assembled:** not yet
**Boot-tested in a VM:** not yet
**Tested on target hardware:** not yet

### Implemented in source

1. Added `aml_walk_namespace_terms`, a separate 64-byte-summary interface with
   a 256-term cap and 16-level namespace nesting cap.
2. Added bounded recursion into the TermList bodies of Scope, Device, Processor,
   PowerResource, and ThermalZone containers. Method bodies are always skipped
   as opaque package ranges.
3. Added AliasOp and ExternalOp parsing, including bounded NameString reads and
   External argument-count validation. The External ObjectType is retained as
   raw ByteData, consistent with the ACPI grammar.
4. Added NameOp parsing for Zero/One/Ones, Byte/Word/DWord/QWord constants, and
   NUL-terminated ASCII strings. Complex initializers such as Buffer, Package,
   references, and computed expressions stop as unsupported.
5. Expanded the summary to count namespace containers, Alias, Name, and External
   terms and to report nested-container count and maximum depth.
6. Added Python reference tests for nested containers, literal types, opaque
   method bodies, malformed data, unsupported initializers, and both limits.

The namespace inventory helper is linked into the kernel object but is not
called at startup. It does not resolve namespace paths, evaluate AML, invoke
methods, parse arbitrary named objects or FieldLists, or access hardware. The
Python tests model the accepted subset and do not execute the NASM implementation.
