# Kernel Position-Independence Contract

## Load model

The UEFI loader allocates the kernel image at a firmware-selected physical
address. The flat kernel is linked with image origin zero, and the 32-byte
transport header stores `kernel_entry` as an image-relative offset. The loader
validates that offset, computes `g_kernel_base + g_kernel_entry_offset`, and
transfers control there. The second address-sized header field is the scalar
runtime footprint (file-backed bytes plus BSS), not a pointer.

The kernel therefore cannot embed a link-time address as though it were the
runtime address of a code or data object. Its internal references must remain
valid when one common load base is added to every image section.

## Source rules

All 22 kernel NASM modules must declare `BITS 64` and `DEFAULT REL` before
instructions. Symbol-only memory references are then encoded RIP-relative;
local and cross-object `CALL`/`JMP` control transfers use PC-relative branch
encodings. References requiring a materialized runtime pointer use `LEA` with
`[rel symbol]` (or the equivalent `DEFAULT REL` symbol-only memory form).

The static image header is the only allowed place for address-bearing data
initializers:

- `dq kernel_entry` is the entry offset because `kernel/linker.ld` starts at
  address zero.
- `dq __kernel_memory_size` is a scalar size, not a runtime pointer.

Symbol differences such as `gdt64_end - gdt64 - 1` are link-time constants:
the common load base cancels. Runtime descriptor pointers are instead
constructed when the kernel initializes the GDT, TSS, and IDT.

Do not use `DEFAULT ABS`, explicit `[abs symbol]` memory operands, an immediate
symbol address such as `mov rax, some_label`, or a symbol-plus-GPR memory
expression as a substitute for a RIP-relative reference. For indexed access,
first materialize the symbol's runtime address with `LEA`, then apply the
register offset.

## Audit implementation

`tools/check_position_independence.py` checks each kernel NASM module for the
addressing mode directive and scans address-bearing data initializers,
symbol-valued immediates, explicit absolute memory operands, and symbol-plus-
register memory expressions. It also checks the zero-origin linker script and
the loader's base-plus-entry-offset handoff. `tools/test_position_independence.py`
contains regression tests for accepted and rejected forms.

Milestone 50 found and corrected a runtime-pointer construction defect in
`kernel/mm/direct_map_install.asm`. The target-validator callback was loaded
with `mov rdx, direct_map_install_target_validate`, which embeds the link-time
image offset. It now uses:

```nasm
lea rdx, [rel direct_map_install_target_validate]
```

This opt-in installer path is not invoked during startup, but the old value
would fail its callback identity check when the kernel load base was nonzero.

## Validation boundary

This contract is currently a source-level audit. It is not a NASM parser and
does not inspect actual object-file relocation records. A native NASM/LLD build
must still be followed by relocation-section inspection and execution at more
than one load base in a VM before position independence is considered proven.
The current environment has not completed the native assembly/link or
QEMU/OVMF boot stages.
