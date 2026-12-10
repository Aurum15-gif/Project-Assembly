# AML Foundation — Milestone 11

## Scope

The kernel source now includes an isolated NASM primitive for decoding the
ACPI AML `PkgLength` field. It handles the one- through four-byte encodings,
including the distinct six-bit single-byte form and four-bit plus following
bytes multi-byte form.

The helper ABI is:

- Input: `RDI` points to the first PkgLength byte; `RSI` is the exclusive end
  of the enclosing, already-validated AML byte range.
- Success (`CF=0`): `EAX` is the total package length, including the encoded
  PkgLength bytes; `EDX` is the encoding width; `R8` points to the first byte
  after the PkgLength field; `R9` is the exclusive package end.
- Failure (`CF=1`): all four output registers are zero.

The decoder verifies that the complete PkgLength field is present before
reading continuation bytes, rejects a decoded size smaller than the encoding
itself, checks pointer additions for overflow, and requires the complete
package to fit within the supplied AML range. The caller remains responsible
for supplying a valid, mapped enclosing range.

## Deliberate limits

This is a parsing primitive, not an AML interpreter. The project does not yet
walk AML opcodes, build a namespace, resolve names, parse method bodies,
evaluate control flow, invoke control methods, or perform AML device
initialization. The helper is listed in the kernel assembly/link manifest but has not yet
been assembled or linked in this environment. It is not called from startup
until a bounded opcode walker and executable test environment exist.

AML is firmware-provided input and is treated as untrusted data. No AML bytes
are written, and this module contains no hardware I/O or MSR access. No power,
thermal, battery, PCI, or device method is evaluated.

## Validation

`tools/test_aml_pkglen.py` exercises a Python reference model with valid
boundary values from 1 byte through the maximum 28-bit PkgLength, all four
encoding widths, nonzero input offsets, truncated fields, impossible lengths,
and enclosing-range overruns. These vectors validate the reference model and
wire-format assumptions; they do not execute the NASM implementation.

`tools/check_source.py` checks the Assembly source contract and confirms that
the new object is included in the build and link. A real NASM assemble/link,
unit execution of the Assembly helper, fuzz testing, and UEFI VM boot testing
remain required.
