# ELF64 program loading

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

The boot check runs the builder against the valid M205 fixture,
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

- ELF class: ELF64, little-endian, current version. `EI_OSABI` is System V
  (0) or GNU (3); Linux ignores this byte. `EI_ABIVERSION` must be 0.
- Machine and type: x86-64 `ET_EXEC` for static images or `ET_DYN` for a
  position-independent main image or interpreter. Other machine types and
  relocatable objects are rejected.
- Header sizes must match the ELF64 ABI. The program-header table must be
  present in the supplied image, use the 56-byte ELF64 entry layout, and
  contain no more than 32 entries.
- At most 16 `PT_LOAD` segments are retained in each fixed-size plan. The
  combined main/interpreter plan must leave two slots for the process stack
  and heap reserves. Zero-file-size BSS-only load segments are valid
  when their nonzero memory extent is in range.
- Every load segment must be readable, have a nonzero memory extent, and
  satisfy `p_filesz <= p_memsz`. File bytes and the entire virtual-memory
  extent must be in bounds and must not wrap.
- Segment memory ranges must lie in the canonical lower-half user interval
  `[0x10000, 0x0000800000000000)`. The entry point must lie inside an
  executable load segment.
- Writable-executable segments are rejected. Load segments may not overlap;
  the page planner also rejects distinct segments that round onto one page.
- Alignment must be zero, one, or a power of two, with file offset and virtual
  address congruent modulo the alignment.
- A static `ET_EXEC` has no `PT_INTERP`. A dynamic main image must be
  `ET_DYN` with `PT_INTERP` and `PT_DYNAMIC`; the resolved interpreter
  must be a non-nested `ET_DYN` image with `PT_DYNAMIC`. A dynamic main
  image without `PT_INTERP` is not started by this loader. The
  kernel applies no relocations and does not read relocation tables; the
  interpreter does that, as on Linux. A nested `PT_INTERP` is rejected. `PT_TLS`, `PT_NOTE`,
  `PT_GNU_STACK`, `PT_GNU_RELRO` and `PT_GNU_PROPERTY` are accepted and
  ignored; the thread pointer is configured separately with
  `arch_prctl(ARCH_SET_FS)`. Other non-loadable metadata headers are ignored
  after the global program-header table has been validated.

## Status contract

`kernel_elf64_build_plan(image, image_size, plan)` uses the System V AMD64
calling convention. It returns one of the `ELF64_STATUS_*` values in
`kernel/rust/src/elf64/plan.rs`. A successful plan has `ELF64_PLAN_FLAG_VALID`,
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

## Starting `/init` from the ext4 snapshot

Once the CPL3 smoke has exited, the loader in
`elf64/init/kernel.rs` starts
`/init` from the ext4 snapshot as a new initial task. The path is resolved
with `ext4_namespace_lookup`, following symbolic links and checking search
permission on every directory. The final inode must be a regular file that
root may execute (`ext4_node_permission` with the execute bit). An empty
snapshot or a missing `/init` prints
`Project Assembly: init: no /init in the ext4 snapshot; skipped` and boot
continues as before. After the task exits, the kernel prints its status with
`Project Assembly: init: /init exited with status (hex): `. Any failure
prints `Project Assembly: init: /init could not be started; status (hex): `
followed by the loader stage and errno, which the QEMU boot test treats as
fatal.

`kernel_first_programs_run` calls the loader and prints the result. The loader
owns path lookup, script handling, static and dynamic image selection,
backing materialization, stack construction, process-root
mapping, sealing and entry. It returns its status in the low 32 bits and the
exit status of the task in the high 32 bits.

| Stage | Step | Status |
| --- | --- | --- |
| `0x100` | `/init` path lookup | Linux errno |
| `0x200` | regular file with an execute bit | `EACCES` (13) |
| `0xB00` | `#!` interpreter lookup and validation | `ENOEXEC` (8), lookup errno or `EACCES` |
| `0x300` | unregister the smoke's retained root | paging status, `0xFF` when absent |
| `0x310` | take the memory pool for process mappings | `ENOMEM` (12) |
| `0x400` | main image load-plan parse | `ELF64_STATUS_*` |
| `0x420`-`0x450` | resolve, check, materialize and parse `PT_INTERP` | lookup errno, `EACCES` or `ELF64_STATUS_*` |
| `0x470`-`0x482` | place interpreter, append reserves, build and combine page plans | `ELF64_STATUS_*` |
| `0x484`-`0x485` | materialize combined backing and verify allocator/access generations | backing status or invalid-plan status |
| `0x486`-`0x488` | prepare Linux stack, map the combined root and seal it | stack, process-map or paging status |
| `0x500`-`0x700` | static image reserves, page plan and backing | `ELF64_STATUS_*` or backing status |
| `0x800`-`0xA00` | static stack, process-root mapping and seal | stack, process-map or paging status |

The reported status combines the stage with the
low errno/status byte.

Before starting `/init`, `kernel_user_process_reset` releases every
descriptor the smoke left open and zeroes the per-process syscall state
(`kernel_user_process_state_start` to `kernel_user_process_state_end`; the part
up to `kernel_user_thread_state_end` has one copy per thread):
descriptors 0-2 return to the console, the root directory becomes the working
directory, signal dispositions return to their defaults and the credentials
become root's. The terminal gets its usual settings; until then it sends output
unchanged. Global state such as the host name and snapshot persists.

### `#!` scripts

An `/init` that starts with `#!` is parsed as Linux's `binfmt_script`
format by `kernel_init_parse_script`. Its first 256 bytes, zero-padded,
must hold the interpreter path, ended by a newline, a blank or a NUL, so the
path is never truncated. The rest of the line after the path and its blanks,
with trailing blanks removed, is one optional argument, which may contain
blanks and may be cut at the buffer's end. The interpreter is looked up from
the root like `/init` and must be a regular file that root may execute. It
becomes the ELF image to load and runs with argv
`{interpreter, [argument], "/init"}`; `AT_EXECFN` stays `"/init"`, as on
Linux. The interpreter must be an ELF executable; nested scripts are refused
with `ENOEXEC`. A script interpreter may itself be a dynamic ELF image with
a supported `PT_INTERP`. `tools/elf64_model.py` mirrors the parsing in
`parse_script_interpreter` and the argv in `script_argv`.

The BusyBox test image's `/init` is a symbolic link to `/tests/busybox.sh`,
whose `#!/bin/sh` line runs the test script under BusyBox `sh` with argv
`{"/bin/sh", "/init"}`; `/bin/sh` is a symbolic link to
`/bin/busybox`.

### Programs started by `execve`

`syscall/exec.rs` handles `execve` and `execveat`. It copies the path,
arguments and environment to kernel memory (at most 1024 strings and 64 KiB,
otherwise `E2BIG`), reads the first page of the file, follows up to five `#!`
interpreters, and plans the image with the same parser as `/init`; the program
headers and the interpreter's path must lie in that first page. `PT_DYNAMIC`
images without an interpreter (static PIE) can be started too.

The new page-table root starts with the kernel's mappings only. Segments are
filled straight from the file, without loading the whole file. Until that root
is complete every error returns to the caller unchanged. Then the process
switches to it and its old memory is freed, or returned to the parent after
`vfork`. The root the first process was loaded into stays registered with the
paging code, so only its user pages are freed.

Descriptors marked close-on-exec are closed and caught signals return to their
default action. Identity, working directory, ignored signals, the signal mask
and the other descriptors stay. Set-user-ID bits are ignored.

### Process layout

`kernel_elf64_append_process_reserves` appends three zero-fill RW+NX
segments to the executable's `PT_LOAD`s and describes them in an
`ELF64_PROCESS_LAYOUT`:

| Reserve | Pages | Placement |
| --- | --- | --- |
| stack | 64 (256 KiB) | ends at `0x7FFFFFFFF000`; the guard page below it stays unmapped |
| brk heap | 256 (1 MiB) | starts on the first page after the highest image byte |

A plan with more than 14 image segments has no room (`CAPACITY`), and an
image whose heap would pass `0x7FFE00000000` is refused (`BOUNDS`). The heap
reserve is only its mapped start: `brk` maps zero pages beyond it as the break
grows, unmaps them as it shrinks, and leaves the break unchanged if another
mapping is in the way or no memory is left. `brk`,
`mmap`, `munmap` and `RLIMIT_STACK` read the running process's reserves from
`kernel_user_heap_base`/`limit`, `kernel_user_mmap_base`/`limit` and
`kernel_user_stack_bytes`; the initial break is the page-aligned end of the
first `kernel_user_image_segments` plan segments. The smoke keeps its
bootstrap reserves. `ELF64_PROCESS_MAP_CONTEXT.stack_segment_index` names the
stack segment for the mapper, which requires it to be a nonempty user RW+NX
extent with a non-present guard page and a 16-byte-aligned top inside user
space, and publishes the stack base and top from it.
A program that `execve` starts has 8 MiB for its stack, as on Linux, of which only
the used pages take up memory.

### Process memory

`mm/user_memory.rs` manages what the running process maps. The page tables
hold every page, its frame and its rights: `mmap` places a mapping in the highest free range below
`0x7FFF00000000`, and the kernel's checks of user pointers read the same
entries. A page without rights keeps a non-present entry with a
software bit set, which holds its address and its frame.

A page gets its frame when it is first used. Until then its entry is not
present but holds the rights, and for a private file mapping or a segment of a
program started by `execve` also the row of the file and the page in it. The
page fault (`AddressSpace::provide`) then takes a zeroed frame or reads the
page from the file. Pages of the same file next to it, up to 16 in an aligned
group, are read at the same time. The first and last page of a segment, which
hold file bytes and zeros, are filled at once, as is the first process's
program. A count for each file of its unread pages keeps the file's row.

The kernel never causes such a fault: `accessible`, which every system call
asks before it touches user memory, gives all pages of the range their frames
first, and for writing also breaks up shared ones. If there is no memory left or
the file cannot be read, the system call returns `EFAULT` and a program that
touches the page gets `SIGBUS`. `mmap` succeeds without enough free memory, but not for a writable
mapping larger than all memory.

The price is one page fault for each page or group on its first use. A program
that must not wait then can call `mlock`, which loads the range at once.

A table per process keeps the file and offset of its private file mappings, up
to 288 after joining neighbours. `fork` copies it and `exec` clears it, and it
keeps the file's row while any process has the file mapped, even without a name
or descriptor. With it `mremap` grows such a mapping with the file's next
bytes, and after `MADV_DONTNEED` the pages come from the file again. When the table
is full, further mappings work but cannot grow, and `MADV_DONTNEED` keeps their
contents.

Frames and new page tables come from one contiguous range of up to 1 GiB,
taken from the page allocator before the first process. A new process starts
with the whole pool free. Frames of the loaded image are not part of it.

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
1. Group and session queries accept PID 0 or any existing process. A negative destination group
takes precedence over PID lookup in `setpgid`. The session leader cannot
change group or create a new session.

Signal probes check the signal number and target before consulting the
disposition. The kernel discards ignored signals, default job
control stops and default-ignore signals. Handlers run when the system call
returns. Before a fresh task starts, process reset clears the
dispositions and blocked mask and disables the alternate signal stack.

### Several processes

`process.rs` holds the table of processes and decides who runs;
`process/kernel.rs` does the work on the machine. There is one kernel stack
and no switch inside a system call. After each call `finish_call` either
returns to the same process or saves its registers, floating-point state, FS
base and per-process variables (the `.bss.process_state` section) in two
frames, and loads those of the next process with its page-table root.

A call that must wait returns before it has changed anything and is made again
once another call has completed. `fork` copies the page tables, and both
processes use the same frames, read-only. A count for each frame tells how many
more users it has. The first write to a shared frame faults and gets a copy;
the last user writes to the frame itself. The entries
for kernel mappings are shared too, so the kernel runs on any process's root. Only
the first process's root is registered with the paging code, so ext4 disk
access passes through it. When the first process ends, all others end with it.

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
`AT_PHENT`, `AT_PHNUM`, `AT_BASE` (`ELF64_EXEC_ARGS.interp_base`, zero
for static images and the interpreter load bias for dynamic images),
`AT_FLAGS` (0), `AT_ENTRY`, `AT_UID`, `AT_EUID`, `AT_GID`, `AT_EGID`,
`AT_SECURE` (0), `AT_RANDOM`, `AT_HWCAP2` (0), `AT_EXECFN`,
`AT_PLATFORM` and `AT_NULL`. `AT_PHDR` comes from
`kernel_elf64_phdr_address`: the image `PT_LOAD` whose file bytes hold the
whole program-header table, or 0 when none does. `AT_RANDOM` uses RDRAND when
the CPU has it and a TSC mix otherwise. At most 64 argv and 64 envp strings
are accepted, their bytes including NULs must fit in 64 KiB, and at least one
free page must remain below RSP. The strings, platform, random bytes and
table are written only through the verified direct-map alias of the stack
backing, under the global paging lock. The entry-stack artifact check binds
its `AT_BASE` load/store sequence to the expected instruction window and
checks its read-then-write effect. The static caller leaves the BSS-backed
field zero; the dynamic path writes the validated interpreter load bias.
Argument-field readability, stack mapping, instruction reachability and CPU
instruction semantics remain explicit assumptions.

For a dynamic main image, the absolute `PT_INTERP` path is resolved through
the live ext4 namespace, including symlink following and demand directory
discovery. The target must be an executable regular file; its verified row is
materialized and its ELF image is parsed into a separate load plan. The target
must be `ET_DYN` with `PT_DYNAMIC`, must not request a nested `PT_INTERP`,
and the combined main/interpreter `PT_LOAD` count must leave room for the
three process reserves. The interpreter is placed in a disjoint aligned user
range. Both images are materialized into one combined backing plan, checked
against the allocator generation and access registry, and otherwise left
exactly as they are on disk.
The main image and interpreter are then mapped into one inactive process root;
the root is rewalked, sealed and entered at the interpreter entry. The stack's
`AT_ENTRY` remains the main executable entry and `AT_BASE` is the interpreter
load bias. QEMU covers missing, static and non-executable interpreter targets,
a valid dynamic interpreter that checks `AT_BASE`, `AT_ENTRY`, both
images' unrelocated words and process identity, and a main image with a PLT
relocation table.

`/init` receives argv `{"/init"}`, envp `{"HOME=/", "TERM=linux"}` and
`AT_EXECFN` `"/init"`. A script receives argv
`{interpreter, [argument], "/init"}`, while `AT_EXECFN` remains
`"/init"`. `tools/elf64_model.py` mirrors the reserves
(`append_process_reserves`), `AT_PHDR` (`phdr_address`), the stack builder
(`build_linux_initial_stack`) and the syscall state of a started process
(`process_syscall_state`). `tools/qemu_init_test.py` (`make qemu-init-test`,
also run by CI's boot step) stores the probe executable built from
`tools/fixtures/init_probe.asm` as `/init`. The probe checks its entry stack,
`brk`, `mmap` with and without a file, `mprotect`, `munmap`, `/dev/zero`,
`/dev/null`, `arch_prctl(ARCH_SET_FS)`, `RLIMIT_STACK`,
`getpid`, `fork`, `vfork`, `wait4` and a pipe between processes from CPL3 and exits with status 6 + argc, 7 as `/init`. A second boot
stores it without execute permission and requires failure status `0x20D`.
A script boot makes `/init` the script `#!/init-link -x  y`, where
`/init-link` is a symbolic link to the probe; the probe checks argv
`{"/init-link", "-x  y", "/init"}` and exits with status 9. Another boot
names a missing script interpreter and requires failure status `0xB02`.

Limits: whether `/init` exits or fails,
startup continues to the ready state; nothing reaps it or starts it again.
The smoke's root is unregistered, but its frames and page tables are not
reclaimed, a bounded one-time leak. Nested `#!` interpreters, the vDSO (`AT_SYSINFO_EHDR`) and `AT_MINSIGSTKSZ`
are not supported yet.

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


## Dynamic interpreter placement and process entry

A non-nested `ET_DYN` interpreter is placed into the fixed
`ELF64_INTERP_LOAD_BASE` arena at `0x0000001000000000`. The arena is aligned
to the maximum supported PT_LOAD alignment (1 GiB). Before changing the
interpreter plan, the kernel checks that the page-rounded main-image end plus
the fixed 256-page brk heap ends below this arena. It then checks that the
rebased interpreter entry, `PT_DYNAMIC` extent and every `PT_LOAD` remain
in canonical user space and that the highest page-rounded interpreter extent
ends below `0x7FFE00000000`. This establishes disjoint main-image,
heap, interpreter, mmap and stack ranges. The interpreter page planner also
rejects internal same-page `PT_LOAD` overlap.

`kernel_elf64_combine_page_plans(main, interpreter, output)` validates two
page plans, checks every range for canonical bounds and cross-image overlap,
and emits one bounded plan. It preserves the main executable's entry point
and concatenates main descriptors before interpreter descriptors. Each
descriptor carries its source-image index, so file offsets remain relative
to the correct image. The multi-image materializer allocates all segment
extents under one allocator mutation lock, rebuilds the page-access registry
once at the resulting generation, resolves and registers each direct alias,
zeroes every extent, then copies from that descriptor's exact source image.
It checks each source's own image bound, copied file contents, BSS suffix,
pre-segment prefix and trailing page padding.

The dynamic-init path validates the completed backing plan against the page
plan and current allocator/access generations. It prepares the main image's Linux stack, maps both images
and the process reserves into one inactive root, rewalks and seals that root,
then enters the interpreter. The stack's `AT_ENTRY` remains the main image
entry while `AT_BASE` contains the interpreter load bias. The synthetic
QEMU test exercises this complete path; it is not a Debian login-shell pass.
