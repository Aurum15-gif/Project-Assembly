# Kernel ELF relocation audit

## Purpose

The native build links a diagnostic ELF64 executable with retained relocation
records (`--emit-relocs`) alongside the flat `KERNEL.BIN` transport image.
`tools/check_relocations.py` parses the ELF directly and rejects load-base
sensitive absolute relocations in allocated kernel sections.

## Accepted relocation model

- Allocated kernel code/data may contain only supported PC-relative x86-64
  relocation types.
- The only permitted absolute relocations are the two image-relative fields
  in `.kernel_header`: `kernel_entry` at offset `0x10` and
  `__kernel_memory_size` at offset `0x18`.
- Both header relocations must have a zero addend and resolve to the expected
  linker symbols.
- The ELF entry point must equal `kernel_entry`; the flat image file end and
  BSS/runtime footprint must agree with the linked output sections and fit the
  bootloader's 4 MiB allocation.
- Output section permissions and page boundaries enforce the expected W^X
  layout: read-only header/rodata, read-only executable text, writable NX data
  and BSS.

## Parser integrity checks

The auditor uses bounded reads for all file-backed sections and validates the
ELF64 little-endian identity, executable type, x86-64 machine, header and
section-header sizes, aligned section-table location, null section zero,
section-name strings, section alignment, symbol-table layout, symbol section
indices, relocation entry layout, relocation symbol references, and relocation
target bounds. Required output sections must each occur exactly once.

Extended ELF section numbering and non-ELF64 formats are intentionally not
supported. The native linker is expected to emit the conventional ELF64 layout
used by LLD for this project; unsupported metadata fails closed.

## Validation boundary

Synthetic ELF fixtures exercise accepted relocation records and malformed
metadata rejection. These tests validate the Python parser, not the NASM source
or the actual linked project image. A successful audit is not a runtime
relocator and does not replace a native build, a QEMU/OVMF boot, or hardware
validation at multiple load addresses.

## Milestone 53 — ELF metadata and table-boundary hardening

The relocation auditor now validates additional ELF metadata before consuming
symbol or relocation records:

- The section-name table must be present, non-empty, and begin with its required
  NUL byte; extended section-name indexing remains explicitly unsupported.
- Static symbol tables must have a complete entry layout, a valid non-empty
  linked string table, a valid local-symbol boundary, and the required all-zero
  first symbol.
- Reserved and extended symbol section indices are rejected rather than
  treated as ordinary section references.
- A declared program-header table must have a valid offset, entry size, and
  complete in-file extent; an offset without entries is rejected.

Five regression cases cover malformed null symbols, local-symbol boundaries,
extended symbol indices, missing section-name tables, and truncated program
header tables. The focused relocation suite now contains 22 tests.

These checks harden the parser against malformed ELF metadata; they do not
replace native assembly, linker output inspection, or UEFI/QEMU execution.


## Milestone 54 — ELF symbol binding boundary validation

The symbol-table parser now enforces the ELF `sh_info` contract instead of
checking only that the declared local-symbol boundary is within the table:

- At least the mandatory null symbol must be included in the local-symbol
  prefix.
- Every symbol before `sh_info` must have `STB_LOCAL` binding.
- Every symbol at or after `sh_info` must not have `STB_LOCAL` binding.

Three regression cases reject a zero local-symbol boundary, a non-local symbol
inside the local prefix, and a local symbol after the prefix. The focused
relocation suite now contains 25 tests. This remains synthetic parser testing;
no native ELF from the project has yet been produced in this environment.
