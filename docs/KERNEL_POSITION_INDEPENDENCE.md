# Kernel Position-Independence Contract

## Load model

The UEFI loader allocates the kernel image at a firmware-selected physical
address. The flat kernel is linked with image origin zero, and the 32-byte
transport header stores `kernel_entry` as an image-relative offset. The loader
validates that offset, adds it to the load address, and
transfers control there. The second address-sized header field is the scalar
runtime footprint (file-backed bytes plus BSS), not a pointer.

The kernel therefore cannot embed a link-time address as though it were the
runtime address of a code or data object. Its internal references must remain
valid when one common load base is added to every image section.

## Source rules

Compiled Rust reaches code and data relative to the instruction pointer
(`-C relocation-model` and `-C relro-level=off` in `kernel/rust/.cargo/config.toml`).
Assembly inside Rust files must do the same: use `lea reg, [rip + symbol]` and
relative calls, never a symbol's address as an immediate or absolute operand.

The image header holds the only two permitted absolute values: the entry offset
and the runtime size. Both are plain numbers because the image is linked at
zero.

## Audit implementation

`tools/check_relocations.py` reads the linked kernel's relocation records during
every build and rejects any absolute relocation outside those two header fields.

Runtime callback addresses must be computed RIP-relatively, never embedded as
link-time image offsets. The direct-map installer (now Rust,
`kernel/rust/src/mm/direct_map_install.rs`) compares the edit context's target
validator against the address of `direct_map_install_target_validate`, which it
takes with a `lea ..., [rip + ...]`, so the identity check holds at any kernel
load base.

## Validation boundary

The relocation audit covers the whole linked image. The QEMU/OVMF boot test runs
the kernel at an address chosen by the firmware.
