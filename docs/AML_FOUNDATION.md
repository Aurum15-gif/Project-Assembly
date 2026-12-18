# AML Foundation — Milestone 14

## Scope

The kernel source now contains five bounded, read-only AML parsing helpers:

1. `aml_decode_pkg_length` decodes one- through four-byte AML `PkgLength`
   fields, rejects nonzero reserved lead bits in multi-byte encodings, and
   bounds the complete package within the caller's enclosing byte range.
2. `aml_parse_namestring` validates root and parent prefixes, `NullName`,
   `NameSeg`, `DualNamePrefix`, and `MultiNamePrefix` encodings. NameSeg
   validation follows the AML grammar: uppercase ASCII `A`–`Z` and `_` are
   valid lead characters; the remaining three positions also allow `0`–`9`.
   Lowercase bytes are rejected rather than normalized.
3. `aml_walk_package_terms` retains the earlier narrow top-level inventory
   interface for six package-bearing opcodes.
4. `aml_skip_scalar_data_object` skips only Zero/One/Ones, Byte/Word/DWord/QWord
   constants, and NUL-terminated ASCII strings. Complex values are unsupported;
   truncated encodings and invalid strings are malformed.
5. `aml_walk_namespace_terms` performs a bounded namespace inventory pass.
   It recognizes `AliasOp` (0x06), `NameOp` (0x08) with the scalar values above,
   `ExternalOp` (0x15), and the namespace package forms `ScopeOp` (0x10),
   `MethodOp` (0x14), `DeviceOp` (ExtOp 0x82), `ProcessorOp` (ExtOp 0x83),
   `PowerResourceOp` (ExtOp 0x84), and `ThermalZoneOp` (ExtOp 0x85).

The namespace walker descends into the TermList bodies of Scope, Device,
Processor, PowerResource, and ThermalZone packages. It skips Method bodies as
opaque ranges, so executable AML statements and method calls are not inspected.
It validates known package headers and NameStrings, checks External argument
counts (0 through 7), and records separate counts for namespace object types.
`ObjectType` is retained as its specified raw ByteData value.

The 64-byte `AML_NAMESPACE_INFO` summary reports completion status, total terms,
counts of Scope/Method/Device/Processor/PowerResource/ThermalZone/Alias/Name/
External objects, nested-container count, and maximum observed depth. Processing
is limited to 256 terms and 16 namespace nesting levels.

A system-level pass, `aml_inventory_system_tables`, now runs during kernel
startup after ACPI root discovery and FADT parsing. It scans the validated DSDT
first, then the duplicate-free SSDT pointers retained by ACPI discovery. It
rechecks each SDT signature, length, and pointer-end arithmetic before passing
the AML payload to the namespace walker. Each SDT is limited to 1 MiB and the
combined AML payload budget is 4 MiB. At most 32 SSDTs are considered, matching
the ACPI discovery inventory cap.

The 76-byte `AML_SYSTEM_INFO` record aggregates per-table outcomes and namespace
counts. Unsupported, malformed, and term/depth-limited tables are recorded as
partial results; one such table does not prevent later tables from being
scanned. Exhausting the aggregate byte budget marks the result truncated and
stops the scan. A DSDT or SSDT may be absent without preventing the other table
type from being inventoried. The pass never evaluates AML or accesses hardware.

## Deliberate limits

This is still not a general AML parser or interpreter. NameOp initializers are
accepted only when they are simple integer constants, Ones/Zero/One, or
NUL-terminated ASCII strings. Buffer, Package, VarPackage, references, computed
expressions, and other DataRefObjects are unsupported. Unknown top-level terms
stop the current pass; the walker never guesses operand lengths or scans
arbitrary operand bytes for opcode-looking values.

Method bodies remain opaque. The walker does not execute AML, resolve names,
build a complete ACPI namespace, parse field lists or OperationRegions, perform
hardware I/O, or initialize power-management hardware. The startup caller passes
only tables already validated by the ACPI discovery and FADT parsers. These
helpers do not establish physical-memory mappings or independently validate
memory ownership; they rely on the bootstrap identity mapping documented in the
implementation status.

## Validation

`tools/test_aml_pkglen.py`, `tools/test_aml_walker.py`,
`tools/test_aml_namespace.py`, and `tools/test_aml_system.py` exercise Python
reference models, not the NASM implementation. The system tests cover DSDT/SSDT
aggregation, per-table failure isolation, malformed SDT envelopes, individual
and aggregate byte caps, and the 32-SSDT inventory cap. `tools/check_source.py`
separately checks the Assembly source contract, bounds, summary ABI layouts,
startup integration, build/link inclusion, and absence of AML execution or
hardware I/O.

`make check` is a source-level validation suite. NASM assembly/linking,
execution-level tests of the Assembly helpers, fuzzing, UEFI VM boot, and physical
hardware testing are still required. NASM and QEMU are not available in the
current build environment.

## Specification references

The accepted byte encodings follow ACPI Specification 6.5, Chapter 20:
[AML Specification](https://uefi.org/specs/ACPI/6.5/20_AML_Specification.html).
In particular, the specification defines Alias, Name, Scope, External, and the
package-bearing namespace objects, and specifies the External argument-count
range. This implementation intentionally supports only a subset of that grammar.
