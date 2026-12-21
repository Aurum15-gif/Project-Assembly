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

- ELF class: ELF64, little-endian, current version. `EI_OSABI` is System V (0)
  or, since M471, GNU (3), which static glibc sets on executables that use
  IFUNC symbols, the pinned BusyBox among them. Linux ignores the byte.
  `EI_ABIVERSION` must be 0.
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

## Private inactive process-root mapping

`kernel_elf64_map_backing_smoke` pairs the page and backing plans by segment
index. It checks the aggregate page count, translates the ELF permission
bits and maps each extent in a fresh inactive root. It finds ledger rows by
virtual base because ledger order can differ from plan order. It checks every
4-KiB leaf and its effective permissions, the absent guard page below the
stack, and the active CR3 identity.

Without `ELF64_PROCESS_MAP_CONTEXT_KEEP_ROOT`, the mapper retires the root,
unmaps in reverse commit order, checks that the journal is empty and verifies
that every image frame remains owned before finalization. The active root
must have no translations for these pages. Both paths rebuild the access
registry at the current allocator generation using only the image extents.
A partial failure leaves the process unpublished and requires the BSP to halt.

## Retained bootstrap process root

Cargo builds the user program in `kernel/rust/fixtures/bootstrap.rs`
separately for the freestanding x86-64 target. Its linker script pins the
write and exit instructions that the negative QEMU tests patch, and keeps
the text and messages within 4,095 bytes. The Rust loader fixture adds an
ELF header page with five load segments and a TLS template at compile time.
The kernel links this complete image as read-only data.

The static boot fixture includes a four-page (16-KiB) zero-fill stack
reservation at `0x70000000`. Its lower guard page is `0x6ffff000` and
the exclusive stack top is `0x70004000`. The loader materializes and maps
this extent as user RW+NX. The stack top and initial RSP are 16-byte aligned.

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
returns to that continuation on the TSS RSP0 stack. Rust restores a saved
IA32_FS_BASE, truncates the exit status to Linux's low eight bits, and prepares
the CPL0 CS/SS/RSP/RIP/RFLAGS frame. The continuation then switches back to the kernel root through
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

## M470 starting `/init` from the ext4 snapshot

Once the CPL3 smoke has exited, `kernel_run_init` starts `/init` from the
ext4 snapshot as a new process, as Linux does for an initramfs. The path is
resolved with `ext4_namespace_lookup`, following symbolic links and checking
search permission on every directory. The final inode must be a regular file
that root may execute (`ext4_node_permission` with the execute bit). An empty
snapshot or a missing `/init` prints
`Project Assembly: init: no /init in the ext4 snapshot; skipped` and boot
continues as before. After `/init` exits, the kernel prints its status with
`Project Assembly: init: /init exited with status (hex): `. Any failure
prints `Project Assembly: init: /init could not be started; status (hex): `
followed by `stage << 8 | status`, which the QEMU boot test treats as fatal:

| Stage | Step | Status |
| --- | --- | --- |
| `0x100` | path lookup | Linux errno |
| `0x200` | regular file with an execute bit | `EACCES` (13) |
| `0xB00` | M472: the `#!` interpreter of a script `/init` | `ENOEXEC` (8) for a line without an interpreter or a nested script, the lookup errno, or `EACCES` |
| `0x300` | unregister the smoke's retained root | paging status, `0xFF` when absent |
| `0x400` | `kernel_elf64_build_plan` | `ELF64_STATUS_*` |
| `0x500` | `kernel_elf64_append_process_reserves` | `ELF64_STATUS_*` |
| `0x600` | `kernel_elf64_build_page_plan` | `ELF64_STATUS_*` |
| `0x700` | `kernel_elf64_materialize_backing` | backing status |
| `0x800` | `kernel_elf64_prepare_linux_stack` | `ELF64_STACK_STATUS_*` |
| `0x900` | map and retain the new root | `ELF64_PROCESS_MAP_STATUS_*`, `0xFF` when not retained |
| `0xA00` | seal the address space | paging status |

The ELF image is the snapshot's contiguous, verified file bytes, so `/init`
goes through the same build-plan, page-plan, backing, mapping, sealing and
CPL3-entry path as the boot fixture. Before it starts,
`kernel_user_process_reset` releases every descriptor the smoke left open and
zeroes the per-process syscall state (`kernel_user_process_state_start` to
`kernel_user_process_state_end`): descriptors 0-2 return to the console, the
root directory becomes the working directory, signal dispositions return to
their defaults and the credentials become root's. Global state such as the
terminal settings, the host name and the snapshot persists.

### `#!` scripts (M472)

An `/init` that starts with `#!` is an interpreter script, parsed as Linux's
`binfmt_script` parses it (`kernel_init_parse_script`). Its first 256 bytes,
zero-padded, must hold the interpreter path, ended by a newline, a blank or a
NUL, so the path is never truncated. The rest of the line after the path and
its blanks, with trailing blanks removed, is one optional argument, which may
contain blanks and may be cut at the buffer's end. The interpreter is looked
up from the root like `/init` and must be a regular file that root may
execute. It runs with argv `{interpreter, [argument], "/init"}`, and
`AT_EXECFN` stays `"/init"`, as on Linux. The interpreter must be an ELF
executable; Linux allows a few levels of nested scripts, but here a nested
script is refused with `ENOEXEC`. `tools/elf64_model.py` mirrors the parsing
in `parse_script_interpreter` and the argv in `script_argv`.

The BusyBox test image's `/init` is a symbolic link to `/tests/busybox.sh`,
whose `#!/bin/sh` line runs the test script under BusyBox `sh` with argv
`{"/bin/sh", "/init"}`; `/bin/sh` is a symbolic link to `/bin/busybox`.

### Process layout

`kernel_elf64_append_process_reserves` appends three zero-fill RW+NX
segments to the executable's `PT_LOAD`s and describes them in an
`ELF64_PROCESS_LAYOUT`:

| Reserve | Pages | Placement |
| --- | --- | --- |
| stack | 64 (256 KiB) | ends at `0x7FFFFFFFF000`; the guard page below it stays unmapped |
| brk heap | 256 (1 MiB) | starts on the first page after the highest image byte |
| mmap arena | 256 (1 MiB) | ends at `0x7FFF00000000` |

A plan with more than 13 image segments has no room (`CAPACITY`), and an
image whose heap would reach the mmap arena is refused (`BOUNDS`). `brk`,
`mmap`, `munmap` and `RLIMIT_STACK` read the running process's reserves from
`kernel_user_heap_base`/`limit`, `kernel_user_mmap_base`/`limit` and
`kernel_user_stack_bytes`; the initial break is the page-aligned end of the
first `kernel_user_image_segments` plan segments. The smoke keeps its
bootstrap reserves. `ELF64_PROCESS_MAP_CONTEXT.stack_segment_index` names the
stack segment for the mapper, which requires it to be a nonempty user RW+NX
extent with a non-present guard page and a 16-byte-aligned top inside user
space, and publishes the stack base and top from it.

### System call dispatch

After the entry checks on the saved user context and retained kernel root,
the Linux dispatcher reads the full number in `rax` from the normalized
interrupt frame. Arguments come from `rdi`, `rsi`, `rdx`, `r10`, `r8` and `r9`.
A completed Rust call replaces only saved `rax` with its result and returns
one to the entry code. Zero leaves the frame intact for the remaining
assembly handlers. A return of two selects the common process exit path
with a status in `rdi`. Explicit exits supply the caller's argument. A
terminating signal supplies 128 plus its number. The exit path takes the
low eight status bits, restores the kernel FS base if necessary and sets
up the return to the kernel stack.

The initial task is PID and TID 1 with parent 0, process group 1 and session
1. Group and session queries accept PID 0 or 1. A negative destination group
takes precedence over PID lookup in `setpgid`. The session leader cannot
change group or create a new session.

Signal probes check the signal number and target before consulting the
disposition. The single-task model discards ignored signals, default job
control stops and default-ignore signals. Installed user handlers still
return `ENOSYS`. Before a fresh task starts, process reset clears the
dispositions and blocked mask and disables the alternate signal stack.

### Single-node page queries

`move_pages` validates the arrays in the active process load plan before
writing any status. A readable address reports node 0. An unreadable address
reports `-EFAULT`. A nonzero target node takes precedence and reports
`-ENODEV`. `migrate_pages` validates the supplied masks without relocating
pages. The CPL3 init probe queries a data page and the unmapped null page
in one call and checks both output slots.

### Linux entry stack

`kernel_elf64_prepare_linux_stack` lays out the entry stack as Linux's
`create_elf_tables` does. The top word stays NULL. Below it are the argv,
envp and `AT_EXECFN` strings in ascending order, then, under a 16-byte
boundary, the `"x86_64"` `AT_PLATFORM` string and the 16 `AT_RANDOM` bytes.
RSP is `(random - (argc + envc + 3 + 38) * 8) & -16`, where argc, the argv
pointers, NULL, the envp pointers, NULL and 19 auxv pairs start. The auxv
order is `AT_HWCAP` (CPUID.1:EDX), `AT_PAGESZ`, `AT_CLKTCK` (100), `AT_PHDR`,
`AT_PHENT`, `AT_PHNUM`, `AT_BASE` (`ELF64_EXEC_ARGS.interp_base`, zero for the current static caller), `AT_FLAGS` (0), `AT_ENTRY`, `AT_UID`,
`AT_EUID`, `AT_GID`, `AT_EGID`, `AT_SECURE` (0), `AT_RANDOM`, `AT_HWCAP2` (0),
`AT_EXECFN`, `AT_PLATFORM` and `AT_NULL`. `AT_PHDR` comes from
`kernel_elf64_phdr_address`: the image `PT_LOAD` whose file bytes hold the
whole program-header table, or 0 when none does. `AT_RANDOM` uses RDRAND when
the CPU has it and a TSC mix otherwise. At most 64 argv and 64 envp strings
are accepted, their bytes including NULs must fit in 64 KiB, and at least one
free page must remain below RSP. The strings, platform, random bytes and
table are written only through the verified direct-map alias of the stack
backing, under the global paging lock. M598 certified the original linked
zero-store instruction as a prerequisite. M599 replaces it with a two-MOV
load/store sequence that reads `ELF64_EXEC_ARGS.interp_base` and writes the
value to `AT_BASE`. The post-link artifact verifier binds the exact instruction
window to its certificate, and the Lean theorem proves the abstract
read-then-write effect. The current static caller leaves the BSS-backed field
zero. Argument-field readability, stack mapping, instruction reachability and
CPU instruction semantics remain explicit assumptions. M600 adds a bounded PT_INTERP path-copy helper. M601 resolves that absolute
path through the live ext4 namespace, including symlink following and demand
directory discovery. The target must be an executable regular file; its
verified row is materialized and its ELF image is parsed into a separate load
plan. The target must be ET_DYN with PT_DYNAMIC, must not request a nested
PT_INTERP, and the combined main/interpreter PT_LOAD count must leave room for
the three process reserves. The linked pair predicate is certified and
mutation-checked. QEMU covers a missing target, a static target, a non-executable target and a
valid non-nested dynamic linker. A valid target deliberately stops before disjoint
rebasing, backing allocation, page-table mapping, entry or AT_BASE publication.

`/init` receives argv `{"/init"}`, envp `{"HOME=/", "TERM=linux"}` and
`AT_EXECFN` `"/init"`. `tools/elf64_model.py` mirrors the reserves
(`append_process_reserves`), `AT_PHDR` (`phdr_address`), the stack builder
(`build_linux_initial_stack`) and the syscall state of a started process
(`process_syscall_state`). `tools/qemu_init_test.py` (`make qemu-init-test`,
also run by CI's boot step) stores the probe executable built from
`tools/fixtures/init_probe.asm` as `/init`. The probe checks its entry stack,
`brk`, `mmap`, `munmap`, `arch_prctl(ARCH_SET_FS)`, `RLIMIT_STACK` and
`getpid` from CPL3 and exits with status 6 + argc, 7 as `/init`. A second boot
stores it without execute permission and requires failure status `0x20D`.
Since M472 a third boot makes `/init` the script `#!/init-link -x  y`, where
`/init-link` is a symbolic link to the probe; the probe checks argv
`{"/init-link", "-x  y", "/init"}` and exits with status 9. A fourth names a
missing interpreter and requires failure status `0xB02`.

Limits: there is one process at a time. Whether `/init` exits or fails,
startup continues to the ready state; nothing reaps it or starts it again. The smoke's root is
unregistered, but its frames and page tables are not reclaimed, a bounded
one-time leak. Nested `#!` interpreters, dynamic interpreter mapping and entry,
the vDSO (`AT_SYSINFO_EHDR`) and `AT_MINSIGSTKSZ` are not supported yet.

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


## M602 disjoint interpreter placement

The resolved, non-nested ET_DYN interpreter is rebased into the fixed
`ELF64_INTERP_LOAD_BASE` arena at `0x0000001000000000`. The arena is aligned
to the maximum supported PT_LOAD alignment (1 GiB). Before changing the
interpreter plan, the kernel checks that the page-rounded main-image end plus
the fixed 256-page brk heap ends below this arena. It then checks that the
rebased interpreter entry, PT_DYNAMIC extent and every PT_LOAD remain in
canonical user space and that the highest page-rounded interpreter extent
ends below the process mmap arena. This establishes disjoint main-image,
heap, interpreter, mmap and stack ranges without guessing page-permission
merges. The interpreter's own page planner then rejects any internal
same-page PT_LOAD overlap.

The M602 synthetic PT_INTERP QEMU init case parses a separate interpreter ELF
file, performs this placement, and builds its page plan. It deliberately stops before physical
backing allocation, page-table mapping, relocations, interpreter entry or
nonzero AT_BASE publication. Serial status `0x473` means placement and page
planning succeeded; it is not a Debian login-shell pass.


## M603 combined main/interpreter page plan

`kernel_elf64_combine_page_plans(main, interpreter, output)` validates two
individually valid page plans, checks every main/interpreter page range for
canonical bounds and cross-image overlap, and emits one bounded plan. The
output preserves the main executable's entry point and concatenates the main
descriptors before the interpreter descriptors. Its image-size field is the
maximum of the two source image sizes; file offsets remain relative to their
own source image and must not yet be passed to the single-source backing
routine. M604 adds an explicit source index to every page descriptor and a
bounded two-entry source table. The multi-image materializer allocates all
segment extents under one allocator mutation lock, rebuilds the page-access
registry once at the resulting generation, resolves and registers each direct
alias, zeroes every extent, then copies from the descriptor's exact source
image. It checks each source's own image bound, byte-for-byte copied contents,
BSS suffix, pre-segment prefix and trailing page padding. The combined backing
plan therefore preserves the one-to-one descriptor order for the subsequent
mapper. The dynamic-init path reaches status `0x484` after successful backing
materialization; it still stops before process-root mapping.

The dynamic-init path now appends the main image's fixed heap, stack and mmap
reserves, builds the main page plan, and combines it with the placed
interpreter page plan. The synthetic linked QEMU fixture also verifies the
combined segment/page totals, main entry preservation and rejection of a
cross-image page collision. Status `0x483` records the earlier combined-planning boundary. M604 advances
the real dynamic-init path through physical backing allocation/population and
reports `0x484` only after that succeeds. No process root is mapped.
