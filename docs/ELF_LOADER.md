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

## M206 page-granular mapping plan

`kernel_elf64_build_page_plan(load_plan, page_plan)` converts a valid
`ELF64_LOAD_PLAN` into an `ELF64_PAGE_PLAN`. Each
`ELF64_PAGE_SEGMENT` stores the page-aligned virtual base, 4-KiB page count,
original file offset/size, original virtual address/memory size, byte offset
within the first page, and mapping policy.

The page policy always includes user access. Writable segments add WRITE;
non-executable segments add NX. The plan retains file and memory byte ranges
so a later population step can zero allocated pages and copy only the
file-backed bytes at the exact first-page offset.

The builder rejects a plan when different PT_LOAD segments round onto the
same 4-KiB page. Their byte ranges may be disjoint, but page protections would
still be ambiguous; this initial mapper chooses a clear rejection over
permission merging. All segments remain within the canonical lower-half user
range, and the total mapping is capped at 65,536 pages.

The QEMU boot smoke runs the assembly builder against the valid M205 fixture,
checks the RX/file-backed and RW/BSS-only descriptors and their flags, then
uses a modified kernel-owned plan to prove that byte-disjoint same-page
segments are rejected and stale output validity/counts are cleared. No
physical pages or page tables are allocated or modified in M206. There is no
CR3 switch, process creation, user stack, or CPL3 transition.

The builder runs once during image preparation. Its bounded, at-most-16
segment scan adds process-startup work only; it does not affect steady-state
input-to-display or audio latency.

## M207 user-permission mapping foundation

M207 qualifies the page-table backend with actual user-accessible leaves in a
private inactive root. It verifies a read-only executable user range and a
separate writable NX user range, including effective permissions propagated
through their common ancestor entries, lifecycle-ledger registration, unmap,
and table reclamation. This smoke is deliberately independent of the M206 ELF
page plan. The next loader step will consume each validated page descriptor
to allocate and map its corresponding physical extent; file-byte population,
BSS zeroing, process creation, and CPL3 entry remain separate work.

## M208 allocator-owned physical backing and population

`kernel_elf64_materialize_backing(image, page_plan, backing_plan, context)`
allocates one contiguous physical extent for each page-plan segment and
publishes an `ELF64_BACKING_PLAN` only after every extent has been initialized
and populated. Each allocation is tagged `PAGE_OWNER_USER_IMAGE`. Before
accessing it, the kernel resolves the complete extent through the installed
direct map and verifies the active supervisor RW+NX translation and WB cache
policy. It registers one generation-bound page-access range per extent and
zeroes the entire extent through that verified alias.

The materializer copies only the segment's original `p_filesz` bytes at the
retained first-page offset. It compares the copied file bytes against the
source image, checks the `p_memsz - p_filesz` BSS suffix is zero, and checks
the unused page prefix and tail padding are also zero. Allocation, access
registration, zeroing, and failure publication are bounded by the existing
allocator, page-access, and direct-map contracts. The QEMU boot smoke executes
this assembly routine on a three-segment static ELF fixture (RX file-backed,
RW BSS-only, and a 16-KiB zero-fill stack reservation), verifies every
owner-ledger extent and the access-registry generation, and requires the
explicit success marker before READY.

M208 deliberately stops before process mapping: no user PTE is installed and
the active kernel root remains supervisor-only at the ELF entry address.
M209 will consume the returned backing plan to map each physical extent at its
ELF virtual-page base in a separate private inactive root using exact RX or
RW+NX user permissions, verify the translations and ledger, and then unmap
the test process image. User-stack setup and CPL3 entry remain later work.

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
- `PT_INTERP` and `PT_DYNAMIC` are not supported in this static-executable
  loader. Since M469, `PT_TLS` is accepted and ignored, like `PT_NOTE`,
  `PT_GNU_STACK`, `PT_GNU_RELRO` and `PT_GNU_PROPERTY`: it only describes the
  thread-local template inside a load segment, and static libc installs the
  thread pointer itself with `arch_prctl(ARCH_SET_FS)`. The embedded boot
  fixture carries a `PT_TLS` header so every boot exercises this path. Other
  non-loadable metadata headers are ignored after the global program-header
  table has been validated.

## Status contract

`kernel_elf64_build_plan(image, image_size, plan)` uses the System V AMD64
calling convention. It returns one of the `ELF64_STATUS_*` values in
`include/elf64.inc`. A successful plan has `ELF64_PLAN_FLAG_VALID`,
a nonzero `segment_count`, the image size, entry point, and ordered load
segments. Invalid or unsupported input clears the published plan validity and
segment count. The validator is a pure parser: it does not retain the source
image pointer or mutate it.

## M209 private inactive process-root mapping

M209 consumes the published page and backing plans, maps each segment at its
ELF virtual-page base with user RX or user RW+NX permissions in a distinct
inactive root, verifies the page walks and ledger, and then retires and
reclaims that root without a CR3 switch. The mapping smoke also rebases the
page-access registry to the new allocator generation while retaining the
populated ELF frames.

## M210 retained bootstrap process-root foundation

M210 adds a four-page (16-KiB) zero-fill stack reservation at
`0x70000000` to the static boot fixture. Its lower guard page is
`0x6ffff000`; the exclusive initial stack top is `0x70004000`. Existing
M208 allocation/population and M209 private-root mapping code materialize and
map the extent as user RW+NX. The process-root walker verifies every stack leaf
and requires the guard translation to be non-present. The computed stack top
and initial RSP are 16-byte aligned.

This fixture reservation is a zero-fill PT_LOAD and still uses
PAGE_OWNER_USER_IMAGE; it is not a reusable process-stack allocator or runtime
process object. The frame builder writes argc=1, argv[0]="hello", an empty
envp, and AT_PAGESZ/AT_ENTRY/AT_NULL through the verified active-root writable
alias, then reads back every word and the NUL-terminated argument string. BSP
and AP GDTs contain accessed DPL3 code/data descriptors, and BSP startup checks
the descriptor contents and TSS RSP0 pointer.

The retained process root also receives the allocator-RAM supervisor direct
map and boot-continuity supervisor identity mappings. Both mapping classes are
independently rewalked and their ledger rows are preserved. The state records
the active kernel-root identity and persistent mapping-build proof. This
completes the M210 process-root foundation; M211 adds a restricted transition
smoke without turning the retained record into a general process object.

## M211 controlled CPL3 entry and exit (in progress)

M211 replaces the old one-byte `RET` fixture with a nine-byte sequence:
`mov eax,42; int 0x80; ud2`. The IDT keeps every other gate at DPL0 and marks
only vector `0x80` as a DPL3 interrupt gate. The user-exit handler accepts
only this fixed bootstrap request after checking the normalized frame's vector,
user CS/SS, saved RIP, saved RSP, exit value, and live process-root CR3.

The interrupt handler does not acquire the shared page-table lock. It rewrites
the frame to a CPL0 continuation; IRETQ first leaves interrupt context and
returns to that continuation on the TSS RSP0 stack. The continuation then
switches back to the kernel root through
`paging_root_set_switch_active_root`. That operation is restricted to one
online BSP with no TLB-IPI sender, validates the registered active and inactive
kernel-covered roots and both sealed PCID-0 lifecycle records, reloads CR3 with
the no-flush bit clear, flushes global translations through CR4.PGE when
enabled, advances the root-set generation, updates both space flush states,
and rebases the BSP CPU-root descriptor. The process root is inactive again
after the round trip and retains its TLB-flush-required state.

The QEMU READY gate requires the one-shot status-42 round-trip marker. This is
not a general syscall ABI, a multi-CPU process switch, recoverable user
exceptions, a scheduler process object, or a hello-printing test. The retained
process state remains marked not activation-ready for general scheduling.
Stage 4 remains incomplete until a static ELF prints `hello` and exits.

## M212 user ELF hello output and exit (in progress)

M212 replaces the status-only fixture with a small write-then-exit program.
The RX PT_LOAD contains the instruction sequence and a NUL-terminated
`hello\r\n` buffer at `0x400040`. The executable file/memory extent is
expanded to include those bytes. The fixture invokes vector `0x80` with the
fixed write operation (buffer pointer plus seven output bytes), then invokes
the fixed exit operation with status 42.

The kernel handler accepts the write only at its exact post-INT RIP, with the
expected user selectors, initial stack pointer, active process-root CR3, fixed
user-buffer address, exact output length, and byte-for-byte buffer contents.
It calls the bounded serial writer while executing on the process root and
returns the byte count in the saved RAX slot. Only one write is accepted.
The subsequent exit is accepted only at its own exact return RIP, with the
fixed exit number/status and a prior successful write. It redirects IRETQ to
the DPL0 continuation; that continuation performs the existing BSP-only
kernel-root restoration before publishing the exit proof.

After the write interrupt returns to CPL3, the fixture compares EAX
against the required seven-byte count. A failed comparison executes `UD2`;
only an exact count reaches the exit request. The exit return RIP therefore
includes this user-mode check and is kept in sync with the encoded fixture.
This verifies the returned byte count in actual user instructions, not just
in the host reference model.

M214 adds a companion negative boot. Its QEMU harness makes a
private copy of the generated ESP and changes only the embedded fixture's
write-result comparison from seven to six. The kernel continues returning
seven, so user mode must take the UD2 branch. The test requires `hello\r\n`
before the fatal exception marker, vector 6, and saved user RIP `0x400016`;
it rejects either CPL3 success marker and requires QEMU to remain halted. The
normal build ESP is never patched. This is a runtime check of the fixture's
failure branch, not a production syscall change.

M216 adds a second companion negative boot for the fixed exit guard.
The test copies the ESP to a private temporary tree and changes only the
embedded user fixture's exit-status immediate from 42 to 43. The kernel must
reject the unsupported status, return to CPL3, and execute the trailing UD2.
The validator requires literal `hello\r\n`, vector 6, saved user RIP
`0x400024`, and saved CS selector `0x23`; it rejects CPL3/exit success
markers and requires QEMU to remain halted. The original build ESP is not
modified. The boot is wired into the native-validation outcome gate and report.
It tests the fixed exit-status guard, not a general process exit API.

The QEMU READY gate requires the literal `hello\r\n` bytes before the
CPL3 round-trip and user-hello success markers. The Python reference model
covers successful write/exit ordering and rejects bad pointers, lengths,
return sites, stacks, root identities, data bytes, repeated writes, and exit
before write. This is a fixture-only bootstrap ABI, not Linux `write`, not a
general syscall table, and not a reusable user-output API. Stage 4 remains
open until QEMU demonstrates the actual user output and exit on boot.

## Remaining Stage 4 acceptance and later loader work

The M212/M213 fixture contains the fixed user-mode hello write, validates the
returned seven-byte count in CPL3, and exits with status 42 through vector
`0x80`. M214 and M215 verify the bad-write fallback and CPL3 exception
provenance; M216 verifies rejection of status 43. The normal boot and both
negative QEMU boots must pass on the native validation runner; source and
reference-model checks alone do not complete Stage 4.

Beyond that acceptance test, add a general process object and lifecycle,
reusable user-stack allocation, controlled syscall/exception policy, and an
SMP-safe address-space activation protocol before running arbitrary user
binaries. The retained process state is not yet scheduler-ready.

The parser runs once per image load, not in the interrupt, scheduler, or input
hot path. Its bounded header/segment scans add process-startup work only; no
steady-state click-to-photon or audio latency is added by this validation
milestone.
