# AML Foundation — Milestone 12

## Scope

The kernel source now contains three bounded, read-only AML parsing helpers:

1. `aml_decode_pkg_length` decodes the one- through four-byte AML `PkgLength`
   form. It validates continuation-byte availability, rejects nonzero reserved
   lead bits in multi-byte forms, enforces the encoded-width minimum, checks
   pointer arithmetic, and bounds the complete package within the caller's
   enclosing byte range.
2. `aml_parse_namestring` validates root and parent prefixes, `NullName`,
   `NameSeg`, `DualNamePrefix`, and `MultiNamePrefix`. It checks each four-byte
   name segment's characters and ensures every byte is within the supplied
   package range.
3. `aml_walk_package_terms` performs a deliberately narrow inventory pass over
   a TermList containing supported package-bearing opcodes: `ScopeOp` (0x10),
   `MethodOp` (0x14), `DeviceOp` (ExtOp 0x82), `ProcessorOp` (ExtOp 0x83),
   `PowerResourceOp` (ExtOp 0x84), and `ThermalZoneOp` (ExtOp 0x85).

For each recognized package, the walker validates `PkgLength`, its `NameString`,
and the known fixed header bytes for Method, Processor, and PowerResource. It
then skips the entire validated package as one unit and records a count. The
32-byte `AML_WALK_INFO` ABI carries the completion status and per-opcode counts;
processing is capped at 256 top-level terms.

## Deliberate limits

This is not a general AML parser or interpreter. The walker only accepts lists
whose top-level terms are from the six supported package forms. On an unknown
opcode it stops with `UNSUPPORTED` at that byte. It does not guess operand
lengths, scan arbitrary operand bytes for opcode-looking values, or attempt to
skip an unrecognized term. Package bodies are treated as opaque and are not
walked recursively, so nested namespace objects are not inventoried yet.

The walker is compiled into the kernel object list but is not called during
startup. It does not build a namespace, parse arbitrary DataRefObjects, evaluate
control flow, invoke methods, execute firmware-provided code, or initialize
hardware. AML remains untrusted, read-only input. The caller must supply a
validated, mapped AML byte range; these helpers do not establish mappings or
validate physical memory ownership.

## Validation

`tools/test_aml_pkglen.py` tests a Python reference model with encoding boundary
values, all four field widths, the maximum 28-bit package length, nonzero input
offsets, truncation, reserved bits, impossible lengths, and range overruns.
`tools/test_aml_walker.py` tests a separate Python reference model for the six
supported forms, NameString prefixes, malformed fixed headers, unsupported
opcodes, malformed bounds, and the 256-term cap. Both scripts explicitly state
that they do not execute the NASM implementation.

`tools/check_source.py` verifies the assembly source contract, ABI size, bound
checks, opcode set, absence of execution/hardware operations, and build/link
inclusion. `make check` passes. A NASM assemble/link, execution-level testing of
the assembly helpers, fuzzing, and UEFI VM/physical boot testing are still
required. NASM and QEMU are not available in the current build environment.
