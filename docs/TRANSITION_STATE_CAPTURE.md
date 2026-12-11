# Live BSP transition-state capture — Milestone 146

## Purpose

arch_capture_transition_state records the BSP's continuation state at an ordinary
System V AMD64 call boundary. It is an input snapshot for a future
candidate-root continuity verifier. It is not a paging validator, activation
backend, or proof that a replacement root can safely be loaded.

## ABI

Include include/transition_state.inc for the 88-byte BSP_TRANSITION_STATE record
and call arch_capture_transition_state with RDI pointing to the record.
EAX returns BSP_TRANSITION_CAPTURE_ERROR_*.

The caller supplies an 8-byte-aligned, writable buffer whose 88-byte extent
does not wrap. The routine rejects null, unaligned, or wrapping output
pointers. It clears the entire record and writes the VALID flag last.

| Offset | Size | Field |
|---:|---:|---|
| 0 | 4 | flags; VALID is published last |
| 4 | 4 | reserved, zero |
| 8 | 8 | RIP: return address immediately after this CALL |
| 16 | 8 | RSP: caller's RSP immediately before this CALL |
| 24 | 8 | RFLAGS observed on routine entry |
| 32 | 2 | GDTR limit |
| 34 | 8 | GDTR base |
| 48 | 2 | IDTR limit |
| 50 | 8 | IDTR base |
| 64 | 2 | TR selector |
| 72–82 | 2 each | CS, SS, DS, ES, FS, GS selectors |
| 84 | 4 | reserved, zero |

The GDTR and IDTR fields preserve the 10-byte SGDT/SIDT memory images,
including their native limit-then-base ordering.

## Capture guarantees and boundaries

- Reads the continuation RIP/RSP, entry RFLAGS, GDTR, IDTR, TR, and segment
  selectors.
- Uses SGDT, SIDT, and STR only to read descriptor-register state.
- Does not execute CLI/STI, LGDT/LIDT/LTR, CR3 writes, TLB invalidations, or
  MSR writes. It does not change the active paging root.
- Does not parse the GDT/IDT, decode the TSS descriptor, inspect TSS RSP0/IST
  pointers, or walk any candidate-root translation.
- Captures FS/GS selectors, not IA32_FS_BASE, IA32_GS_BASE, or
  IA32_KERNEL_GS_BASE. It therefore does not describe all segment-related
  addressing state.
- Does not capture the current CR3/CR4/EFER values; those must be refreshed and
  reconciled with the existing paging-context snapshot separately.
- Is not called from kernel_entry; startup and the inherited UEFI root are
  unchanged. The caller must provide a resident writable output record and
  arrange an appropriate quiescent capture point (currently IF remains clear).

This snapshot is deliberately partial. A later verifier must check the record
against the candidate page tables and close the remaining descriptor, TSS,
FS/GS-base, paging-mode, and post-switch reference dependencies before any
CR3 activation work is considered.


## M147 candidate-root continuity check

`address_space_build_verify_transition_state(RDI=ADDRESS_SPACE_BUILD_CONTEXT *,
RSI=BSP_TRANSITION_STATE *)` is a separate read-only check against the prepared
candidate root. It requires the build's sealed state and a valid inactive-root
context; it rejects a candidate that aliases the active root.

The verifier checks identity translations and 4-KiB leaf policy for:

- the captured continuation RIP (supervisor, read-only, executable);
- the eight-byte saved return-address slot at captured caller RSP
  (supervisor, writable, NX). The capture routine has returned by the time
  this snapshot is consumed, so its own transient return slot at RSP-8 is no
  longer live;
- the complete GDTR extent (`limit + 1` bytes);
- the complete 4096-byte IDTR extent.

All four extents must be supervisor identity mappings. Data ranges must be
writable/NX; the code range must be read-only/executable. The walker also
rejects user mappings, non-4-KiB leaves, non-WB leaf selectors, PAT, and global
translations for these transition-critical pages. Selector values must be
ring-0 GDT selectors and fit within the captured GDTR limit. IF must be clear
in the captured RFLAGS.

This check does not parse GDT or IDT descriptor contents, decode the TSS base,
inspect RSP0/IST pointers, walk every IDT handler target, capture FS/GS MSR
bases, or validate fresh CR3/CR4/EFER state. It is not called by startup and is
not folded into the activation READY report. Passing it is not permission to
load CR3.
