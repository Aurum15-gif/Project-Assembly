# Live BSP transition-state capture — Milestone 146

## Purpose

arch_capture_transition_state records the BSP's continuation state at an ordinary
System V AMD64 call boundary. It is an input snapshot for a future
candidate-root continuity verifier. It is not a paging validator, activation
backend, or proof that a replacement root can safely be loaded.

## ABI

Use the 144-byte BSP_TRANSITION_STATE record (`BspTransitionState` in
kernel/rust/src/address_space_build.rs, size and offsets asserted there)
and call arch_capture_transition_state with RDI pointing to the record.
EAX returns BSP_TRANSITION_CAPTURE_ERROR_*.

The caller supplies an 8-byte-aligned, writable buffer whose 144-byte extent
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
| 88 | 8 | CR0 |
| 96 | 8 | raw CR3 (including any active PCID bits) |
| 104 | 8 | CR4 |
| 112 | 8 | IA32_EFER |
| 120 | 8 | IA32_FS_BASE |
| 128 | 8 | IA32_GS_BASE |
| 136 | 8 | IA32_KERNEL_GS_BASE |
| 144 | — | end of record |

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
- Captures FS/GS selector values and the IA32_FS_BASE, IA32_GS_BASE, and
  IA32_KERNEL_GS_BASE MSRs as separate fields. The selector and base state are
  not interchangeable.
- Does not capture the current CR3/CR4/EFER values; those must be refreshed and
  reconciled with the existing paging-context snapshot separately.
- Kernel startup installs a private GDT and clears inherited FS/GS selectors
  because bootstrap code does not use FS/GS addressing. The later snapshot
  records the live FS/GS bases independently; no WRMSR is used to normalize
  these selectors.
- The routine is called by the opt-in M176 activation-readiness path only after
  the candidate address space is built and sealed. The caller must provide a
  resident writable output record and arrange a quiescent capture point
  (currently IF remains clear). The candidate root remains inactive.

This snapshot is deliberately partial. A later verifier must interpret the
captured paging mode, PCID semantics, segment bases, descriptor state, TSS
pointers, and remaining post-switch references against the candidate page
tables before any CR3 activation work is considered.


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


## M148 descriptor-content and handler verification

`address_space_build_verify_descriptor_state(RDI=ADDRESS_SPACE_BUILD_CONTEXT *,
RSI=BSP_TRANSITION_STATE *)` first reruns the M147 live-range verifier, then
checks the concrete descriptor contents and their candidate-root reachability.

- The GDT must be exactly 40 bytes: null, flat ring-0 code, flat ring-0 data,
  and a 16-byte 64-bit TSS descriptor. CS/SS/DS/ES and TR must match the
  bootstrap selectors; FS/GS may be null or the kernel data selector.
- The TSS descriptor must have the 104-byte limit, valid 64-bit busy-TSS
  access byte (0x8B), zero reserved fields, and a nonzero 16-byte-aligned
  base. The busy form is expected because `LTR` has already loaded it;
  initialization writes the available form (0x89) before `LTR`.
- The full 104-byte TSS must be supervisor identity-mapped writable/NX.
  Reserved fields and the I/O-map base are checked. RSP0 and IST1/2/3 must be
  nonzero, page-aligned, mutually disjoint 16-KiB stacks; each entire stack
  extent is rewalked as supervisor identity-mapped writable/NX memory.
- All 256 IDT gates must be present ring-0 interrupt gates (0x8E), use the
  kernel code selector, have zero reserved dwords, and use IST2 for vector 2,
  IST1 for vector 8, IST3 for vector 18, and IST0 for all other vectors.
  Each reconstructed handler address is rewalked as supervisor identity-mapped
  read-only/executable code.

This remains a software audit. It is not called by startup or the activation
READY path, does not alter GDT/IDT/TR/TSS state, and does not switch CR3. The
native build validates assembly/linking; hosted source tests validate the
contract. The QEMU startup path does not invoke this audit routine.


## M150 paging-mode and segment-base consistency verification

`address_space_build_verify_cpu_state(RDI=ADDRESS_SPACE_BUILD_CONTEXT *,
RSI=BSP_TRANSITION_STATE *)` validates the M149 snapshot against the freshly
revalidated active `PAGING_INFO` and the sealed inactive candidate.

- It calls `paging_space_validate_pair`, which rechecks live CR0/CR3/CR4/EFER,
  target/active paging-mode compatibility, PCID-0 metadata, and root ownership.
  The captured CR0, raw CR3, CR4, and EFER must exactly match that live active
  snapshot.
- It requires CR0.PE, CR0.PG, CR0.WP, CR4.PAE, EFER.LME, EFER.LMA, and EFER.NXE.
  CR4.LA57 must match the candidate's four- or five-level mode, and CR4.PGE and
  CR4.PCIDE must match their `PAGING_INFO` capability flags.
- The current address-space policy reserves PCID 0. The verifier rejects a
  nonzero space PCID, CR3's no-flush bit, nonzero PCID bits when PCIDE is on,
  and reserved CR3 low/high address bits. The masked active CR3 root must match
  the fresh active `PAGING_INFO` root; the inactive candidate remains separate.
- It re-reads IA32_FS_BASE, IA32_GS_BASE, and IA32_KERNEL_GS_BASE and requires
  them to match the capture. Every nonzero base must have a supervisor identity
  mapping in the candidate with a WB/PAT0, NX, non-global leaf. The base-anchor policy accepts 4-KiB,
  2-MiB, or 1-GiB leaves and interprets the PAT bit at the correct leaf-specific
  position. It permits either writable or read-only data pages and validates
  the base address only; it does not prove every later offset-based segment
  access.

The M148 descriptor auditor now calls this M150 verifier after the M147 live
range check. Both routines remain standalone: startup and the activation READY
path do not call them. This is a software consistency check, not a transition
execution test or permission to load CR3. NMI/MCE behavior and a closed-world
inventory of every segment-relative reference remain separate requirements.


## M151 live PAT/MTRR and effective-WB continuity check

Before its candidate-root range walks, M147 now obtains the retained
`CACHE_POLICY_INFO` record from the direct-map install context and calls
`cache_policy_verify_live_snapshot`. That routine re-reads IA32_PAT,
IA32_MTRRCAP, IA32_MTRR_DEF_TYPE, all enabled fixed MTRRs, and every variable
MTRR base/mask pair. It validates the snapshot against the normalized range
records and the captured CR0 paging/cache-mode bits.

The shared range walker now requires a cache-policy record and calls
`cache_policy_range_is_wb` for each touched 4-KiB physical page after verifying
identity translation, permissions, and the leaf PAT selector. Thus the
captured RIP, stack probe, GDT/IDT storage, TSS, all RSP0/IST stacks, IDT handler
pages, and nonzero FS/GS base anchors must also resolve to effective WB under
MTRR plus PAT[0]. 2-MiB/1-GiB leaves are checked at 4-KiB subpage increments.

This is a point-in-time BSP software audit. It does not lock MTRRs, coordinate
APs, prevent later firmware/SMM changes, or prove cache-policy consistency on
other processors. It is not invoked by startup or activation READY and does
not execute a CR3 switch. Cache/PAT/MTRR, CR, page-table, and TLB state remain
unchanged.
