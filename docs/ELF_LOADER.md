# ELF64 static executable loading

## M205 scope

M205 implements a bounded validator for x86-64 ELF64 `ET_EXEC` images.
The validator produces a kernel-owned `ELF64_LOAD_PLAN` containing only
validated `PT_LOAD` extents and the executable entry point. It does not
allocate physical pages, modify page tables, create a process, enable user
segments, or enter CPL3.

A boot-time smoke invokes the real assembly validator twice: it first passes a
truncated image and requires a bounds error with an invalid plan, then passes a
well-formed static executable fixture and checks each returned plan field.
This keeps the first loader step independent of process address-space state.

## Accepted image ABI

- ELF class: ELF64, little-endian, current version, System V ABI.
- Machine and type: x86-64 `ET_EXEC`; relocatable objects, shared objects,
  dynamic executables, and other machine types are rejected.
- Header sizes must match the ELF64 ABI. The program-header table must be
  present in the supplied image, use the 56-byte ELF64 entry layout, and
  contain no more than 32 entries.
- At most 16 `PT_LOAD` segments are retained in the fixed-size plan. Zero-file-size BSS-only load segments are valid when their nonzero memory extent is in range.
- Every load segment must be readable, have a nonzero memory extent, and
  satisfy `p_filesz <= p_memsz`. File bytes and the entire virtual-memory
  extent must be in bounds and must not wrap.
- Segment memory ranges must lie in the canonical lower-half user interval
  `[0x10000, 0x0000800000000000)`. The entry point must lie inside an
  executable load segment.
- Writable-executable segments are rejected. Load segments may not overlap;
  the initial loader avoids ambiguous page-level permission merging.
- Alignment must be zero, one, or a power of two, with file offset and virtual
  address congruent modulo the alignment.
- `PT_INTERP`, `PT_DYNAMIC`, and `PT_TLS` are not supported in
  this static-executable milestone. Other non-loadable metadata headers are
  ignored after the global program-header table has been validated.

## Status contract

`kernel_elf64_build_plan(image, image_size, plan)` uses the System V AMD64
calling convention. It returns one of the `ELF64_STATUS_*` values in
`include/elf64.inc`. A successful plan has `ELF64_PLAN_FLAG_VALID`,
a nonzero `segment_count`, the image size, entry point, and ordered load
segments. Invalid or unsupported input clears the published plan validity and
segment count. The validator is a pure parser: it does not retain the source
image pointer or mutate it.

## Later loader work

Subsequent Stage 4 milestones will consume the validated plan to allocate and
map private user pages, zero BSS-only portions, establish a user stack, install
ring-3 code/data selectors and a safe privilege-transition stack, and enter the
static test program. Only after that real transition exists can the kernel
verify the roadmap acceptance test: a static ELF prints `hello` and exits.

The parser runs once per image load, not in the interrupt, scheduler, or input
hot path. Its bounded header/segment scans add process-startup work only; no
steady-state click-to-photon or audio latency is added by this validation
milestone.
