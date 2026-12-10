# AML Foundation — Milestone 13

## Scope

The kernel source now contains five bounded, read-only AML parsing helpers:

1. `aml_decode_pkg_length` decodes one- through four-byte AML `PkgLength`
   fields, rejects nonzero reserved lead bits in multi-byte encodings, and
   bounds the complete package within the caller's enclosing byte range.
2. `aml_parse_namestring` validates root and parent prefixes, `NullName`,
   `NameSeg`, `DualNamePrefix`, and `MultiNamePrefix` encodings.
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

## Deliberate limits

This is still not a general AML parser or interpreter. NameOp initializers are
accepted only when they are simple integer constants, Ones/Zero/One, or
NUL-terminated ASCII strings. Buffer, Package, VarPackage, references, computed
expressions, and other DataRefObjects are unsupported. Unknown top-level terms
stop the current pass; the walker never guesses operand lengths or scans
arbitrary operand bytes for opcode-looking values.

Method bodies remain opaque. The walker does not execute AML, resolve names,
build a complete ACPI namespace, parse field lists or OperationRegions, perform
hardware I/O, or initialize power-management hardware. It is compiled into the
kernel object list but is not called during startup. The caller must supply a
validated, mapped AML byte range; these helpers do not establish mappings or
validate physical memory ownership.

## Validation

`tools/test_aml_pkglen.py`, `tools/test_aml_walker.py`, and
`tools/test_aml_namespace.py` exercise Python reference models, not the NASM
implementation. The namespace tests cover nested namespace containers,
Alias/Name/External terms, scalar literal widths, strings, opaque Method bodies,
malformed fields, unsupported complex initializers, and both caps.
`tools/check_source.py` separately checks the Assembly source contract, bounds,
ABI sizes, build/link inclusion, and absence of AML execution or hardware I/O.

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
