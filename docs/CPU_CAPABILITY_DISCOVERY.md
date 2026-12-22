# CPU Capability Discovery

## Milestone 5 scope

`kernel/rust/src/cpu/cpuid.rs` (Rust since M645; formerly `kernel/cpu/cpuid.asm`) provides a read-only CPUID probe. It is called by the
kernel after the BSS area has been cleared, the private GDT/IDT/TSS have been
installed, and the optional serial console has been initialized.

The routine receives a pointer to a 64-byte `CPU_INFO` record in RDI and
returns zero in EAX. The record is private kernel state; it is not added to the
UEFI boot-information ABI.

## Collected information

- CPUID vendor string and maximum supported basic/extended leaves.
- Leaf 1 feature words and logical-processor count hint.
- Leaf 7 EBX feature word when basic leaf 7 is available.
- Extended leaf 0x80000001 feature words when available.
- Extended leaf 0x80000007 EDX, including the invariant-TSC indication.
- Physical and virtual address-width fields from extended leaf 0x80000008.
- A 64-bit summary bitset for selected features such as FPU, TSC, MSR, PAE,
  APIC/x2APIC, SSE2, XSAVE, AVX/AVX2, SYSCALL, NX, 1 GiB pages, RDTSCP,
  long mode, invariant TSC, MTRR support, and PAT support.

The exact record offsets are defined in `kernel/rust/src/cpu_info.rs`. Its size is
compile-time constrained to 64 bytes.

## Safety and interpretation

This is discovery only. The routine does not write control registers, MSRs, or
XCR0; it does not execute XGETBV or any optional SIMD instruction. It checks
the maximum supported leaf before reading optional leaves.

A feature bit means that the relevant CPUID indication was observed, not that
the kernel has enabled the feature or is ready to execute it. In particular:

- AVX and AVX2 require a later OSXSAVE/XCR0 initialization path before use.
- CPUID.OSXSAVE is state-dependent on CR4.OSXSAVE; it is not simply a static
  hardware-capability flag.
- The leaf 1 logical-processor field is only a topology hint. It is not a
  count of processors the kernel has started or verified online.
- The address-width fields are architectural limits, not proof that the
  current paging implementation uses those widths.
- MTRR/PAT bits report CPUID support only. They do not prove that MTRRs are
  enabled, that the current PAT entries are valid for a proposed mapping, or
  that a physical interval resolves to write-back. The read-only cache-policy
  snapshot and effective-WB checks are documented in `docs/CACHE_POLICY.md`.
- This module records a selected subset of features and is not an exhaustive
  CPU feature database.

The kernel's earlier boot-information CPUID fields remain for boot diagnostics.
The new `CPU_INFO` record is the extensible internal snapshot used by future
CPU initialization and scheduler work.

## Validation state

Source-level checks confirm that the routine is part of the kernel link inputs,
that optional leaves are guarded, and that it avoids XGETBV, WRMSR, and control-
register writes. NASM assembly, link integration, VM behavior, and target CPU
results remain unverified because NASM and QEMU are unavailable in the current
workspace.
