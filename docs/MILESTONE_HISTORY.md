## CPL3 saved exception privilege provenance (Milestone 215)

M215 extends the M214 negative CPL3 write-return boot with the saved code
selector diagnostic. The common fatal exception dispatcher prints the CS
selector saved from the normalized interrupt frame after the saved RIP. The
negative boot requires vector 6 at user RIP `0x400016` with selector
`0x23` (RPL 3), rejecting missing or ring-0 selector output. The new string
is checked by the candidate-process-root fault-path audit as supervisor
read-only/NX. This distinguishes an exception raised at CPL3 from a kernel
fault at the same address.

## CPL3 bad write-return negative-boot harness (Milestone 214)

M214 adds a second OVMF/QEMU run for the static CPL3 fixture. The harness
copies the generated ESP to a private temporary tree and changes only the
fixture's expected write-count comparison from seven to six. Because the
kernel still returns seven, the user instruction stream must execute UD2
instead of reaching exit. The validator requires the prior user-stack proof,
literal `hello\r\n` output, vector 6 at RIP `0x400016`, absence of successful
exit markers, and a still-running fatal HLT loop. The normal `build/esp` image
is left unchanged. The native workflow and report include the additional
negative-boot gate. The QEMU execution result remains pending.

## CPL3 user write return-value validation (Milestone 213)

M213 makes the static CPL3 fixture verify the result returned by its bounded
write operation. After vector 0x80 returns, user code compares EAX with the
expected seven-byte count and executes UD2 on a mismatch; only a matching
result reaches the status-42 exit call. The exit post-INT RIP moves to
0x400024, and the assembly ABI, Python reference model, startup fixture tests,
and ELF-loader/exception contracts use that exact return site. The user image
remains the fixed hello buffer and single-BSP bootstrap fixture.

## Retained bootstrap process-root foundation (Milestone 210)

M210 completes the four-page guarded user stack reservation at
`0x70000000`, its non-present lower guard page, and a 16-byte-aligned
exclusive top at `0x70004000`. It builds and verifies the initial SysV AMD64
stack (argc=1, argv[0]="hello", empty envp, AT_PAGESZ/AT_ENTRY/AT_NULL), adds
accessed DPL3 code/data descriptors to BSP and AP GDTs, verifies the BSP TSS
RSP0 stack, and retains a private process root with user image/stack mappings
plus independently verified supervisor direct-map and boot-continuity ranges.

The stack remains a fixture PT_LOAD backed by PAGE_OWNER_USER_IMAGE, not a
reusable stack allocator. M210 prepares the privilege boundary but does not
enter CPL3; the one-shot transition smoke is a separate M211 slice.

## Map populated ELF64 backing in an inactive process root (Milestone 209)

M209 consumes the M206 page plan and the M208 physical backing plan. It
allocates a fresh PAGE_OWNER_PAGE_TABLE root, zeroes it through a verified
active-root direct-map alias, and registers the new root in the sealed root
inventory as inactive. A separate PAGING_SPACE ledger and mapping/commit
contexts use a generation-independent allocator-ledger validator for
PAGE_OWNER_USER_IMAGE pages, because page-table allocation legitimately
changes allocator generation while the image extents remain owned.

Every image page is committed at its exact ELF virtual address with its user
RX or user RW+NX policy. The kernel verifies each physical translation,
4-KiB leaf, U/S/RW/NX bits, effective ancestor permissions, and exact ledger
row. It retires the inactive root, unmaps all image pages, checks that all
mapping rows and table ownership journal entries are gone, then finalizes the
empty root so its descriptor and root page are reclaimed. The active kernel
root is checked for absence at every ELF image VA, and CR3 is checked before
and after teardown.

Because temporary root and child-table allocations changed allocator
generation, M209 reinitializes PAGE_ACCESS_INFO and registers the retained
PAGE_OWNER_USER_IMAGE extents again through fresh verified direct-map aliases.
The QEMU READY marker is emitted only after this generation rebase succeeds.
No root activation or CPL3 transition occurs.

## Materialize allocator-owned ELF64 page backing (Milestone 208)

M208 consumes a validated M206 page plan and allocates one contiguous physical
extent per segment under PAGE_OWNER_USER_IMAGE. The direct-map resolver proves
complete planned-range coverage, the live root's supervisor RW+NX translation,
and WB cache policy before a page is accessed. The access registry is rebuilt
against the post-allocation allocator generation; each extent is registered
with its verified alias and zeroed in full. The kernel then copies exactly the
file-backed bytes at the original first-page offset, compares the copy against
the source image, and independently checks the BSS suffix and page prefix and
tail padding remain zero. The QEMU startup smoke exercises the real assembly
materializer using a two-segment image containing an RX file-backed segment
and an RW BSS-only segment. The pages remain supervisor-only; no user mapping,
process, or CPL3 transition is performed.

## User-accessible inactive-root mapping permissions (Milestone 207)

M207 extends the allocator-backed mapping smoke to verify user-mode permissions
in an address space that remains private and inactive. Two pages are committed
as read-only executable user mappings and a second disjoint two-page range is
committed as writable, non-executable user data. The kernel walks all four
translations and checks exact physical addresses, 4-KiB leaves, U/S and R/W
bits, NX state, effective permissions, and the sorted lifecycle ledger.
Unmapping all four leaves reclaims the shared child-table chain while retaining
the caller-owned data pages and inactive root. The QEMU boot gate requires an
explicit success marker. No ELF bytes are copied, BSS is not zeroed, the M206
page plan is not consumed, and no process or CPL3 transition is performed.

## Per-AP startup resource reservation (Milestone 203)

M203 enumerates every enabled non-BSP processor in the validated MADT
inventory and reserves a distinct six-page scheduler stack plus CPU-local
extent for each AP. Each allocation is checked against the allocator
generation and exact owner-ledger rows, then retained in a MADT-indexed
resource/launch slot before page-access initialization seals the allocator
generation. The four-vCPU QEMU gate requires three unique APIC-ID reservations.
This milestone reserves resources for all APs; mapping, launch, online
admission, and preemptive dispatch for every AP remain M204 work. Native
validation run #2975 passed all 17 required gates, including source and ABI
audits, boot regressions, transactional build tests, firmware and memory
checks, native assembly/linking, QEMU UEFI boot, NMI, machine-check,
double-fault/IST1, and final enforcement.

## AP-local preemptive thread dispatch (Milestone 202)

M202 extends the first admitted AP's six-page retained stack with two private
worker stacks and CPU-local frame slots. The AP's dedicated vector-33 timer
saves the interrupted worker frame and publishes the other worker's frame;
the AP ISR restores through the CPU-local pending-frame pointer without
reading or clearing the BSP scheduler's switch-frame state. BSP opens AP
dispatch only after the remote GLOBAL TLB acknowledgement barrier, then
requires both worker counters and multiple context switches. QEMU verifies the
AP scheduler identity matches the online-admission identity. Native
validation run #2951 passed all 17 required gates, including host audits,
native assembly/linking, QEMU UEFI boot, NMI, machine-check, double-fault/IST1,
and final enforcement.

## AP-local periodic timer delivery (Milestone 201)

After M199 admits the first AP and M200 completes the remote global TLB
invalidation barrier, M201 programs that AP's local-APIC timer in periodic
mode on dedicated vector 33. xAPIC uses the guarded local-APIC mapping;
x2APIC uses the timer LVT/divide/initial-count MSRs. The AP timer ISR has an
isolated register/IRET path and never reads or clears the BSP's shared scheduler
switch-frame slot. Its callback validates the current APIC ID against the
retained CPU-local record, increments that AP's scheduler tick counter, and
issues the mode-specific local EOI. BSP waits with a finite budget for a
nonzero AP tick before starting its own scheduler. QEMU requires the tick
marker's APIC ID to match the AP online and remote-TLB acknowledgement IDs.
This milestone proves AP-local periodic timer delivery. Native validation
run #2943 passed all 17 required gates, including native linking, QEMU UEFI
boot, NMI, machine-check, double-fault/IST1, and final enforcement.

## Remote global TLB invalidation (Milestone 200)

After M199 admits the first AP and enables its interrupt path, BSP acquires the
owner-aware mutation lock and issues a bounded GLOBAL TLB invalidation through
the real vector 0xF1. The AP validates the request and root-set generation,
invalidates its local translations, and publishes the exact acknowledgement.
BSP verifies matching request/acknowledgement generations, zero error state,
and an empty pending barrier before releasing the lock and starting the BSP
scheduler. Native validation run #2926 passed all 17 required validation steps.

## Bounded AP INIT transport (Milestone 189)

M189 uses the validated MADT inventory to select the first enabled non-BSP
processor, prepares its INIT/SIPI command template, and sends only INIT assert
and INIT deassert through bounded xAPIC or x2APIC ICR delivery. Each command
has a finite ICR delivery-status poll; two 10-ms INIT delays use bounded PIT
channel-2 polling rather than an assumed TSC frequency. The QEMU boot gate
requires the selected APIC ID in the serial log and verifies the SMP online
count remains one. The target AP is left waiting for SIPI. No SIPI is sent, no
trampoline executes, and no AP is admitted to the scheduler.

## BSP TLB IPI transport (Milestone 188)

M188 installs the write-once `apic_send_tlb_ipi` callback under the owner-aware
global paging lock and enables IDT vector 0xF1. The callback validates the
destination CPU descriptor and exact request generation, then sends only a
fixed TLB-vector IPI using bounded xAPIC ICR or x2APIC ICR delivery. The vector
handler resolves the current APIC ID, routes live requests to
`paging_smp_handle_tlb_ipi`, and issues the mode-specific EOI. Startup sends a
real self-IPI to the BSP and requires the armed handler branch to acknowledge
it before READY. The BSP root metadata handoff, 128-byte CPU inventory alignment,
and kernel-covered root membership checks are part of this milestone. APs
remain PRESENT/OFFLINE; this proves local delivery and callback wiring, not
remote shootdown or AP startup. Native validation run #49219993115 passed all
required build, QEMU/OVMF boot, NMI, machine-check, and double-fault gates.

## BSP scheduler and kernel threads (Milestone 187)

A preemptive BSP round-robin scheduler runs two kernel threads on separate
16-KiB stacks. The periodic local-APIC timer saves the outgoing normalized
176-byte long-mode interrupt frame and switches to the other thread's frame.
The frame includes the hardware-saved RSP and SS slots consumed unconditionally
by IRETQ in 64-bit mode. The QEMU gate requires actual A-B-A-B serial output
before the scheduler-ready and kernel READY markers. Native validation run
#49215744385 passed source/audit, assembly/link, normal boot, NMI, machine-check,
and double-fault tests. Stage 2 is complete; the scheduler remains BSP-only.

## recoverable kernel breakpoint exception (Milestone 185)

Vector 3 (#BP) is resumable; the startup INT3 smoke verifies that IRETQ
restores all 15 general-purpose registers, RSP, and selected DF/IF RFLAGS
state. NMI, machine check, double fault, and other exceptions retain their
fatal handling.

## GitHub CLI-free hourly auto-merge (Milestone 186)

The self-hosted hourly checker uses GitHub's REST API through Python's standard
library instead of relying on the GitHub CLI being installed on the runner.
The helper validates the target branch and exact tested head SHA, respects
draft and do-not-merge opt-outs, and fails closed when GitHub rejects a merge.

## firmware isolation after kernel-root activation (Milestone 181)

After the M180 self-walk, startup walks two addresses in the live kernel root
that must not be mapped and requires `PAGING_ERROR_NOT_PRESENT` for each:
the former firmware root page at its identity address and the null page at
VA 0. This verifies those two absent aliases; it does not prove that every
former firmware page-table page is inaccessible through all possible aliases.
Failure prints the stage, VA, and flags, then halts. The QEMU boot test requires
the isolation marker before READY, and `tools/check_source.py` enforces both
negative walks.

## post-activation kernel-root self-walk (Milestone 180)

After the M179 CR3 handoff, the kernel walks its own live page tables. The new
`direct_map_resolve_table` resolver reaches table pages only through the
high-half direct map, and only when the live CR3 is the root that map was
installed into. The walk proves kernel code is identity-mapped read/execute,
the live stack is read/write and NX, and the root table's direct-map alias
translates back to the root page. A source check now rejects exported code
placed outside `.text`, the mistake this milestone's first boot exposed.

## BSP kernel-root CR3 activation (Milestone 179)

M179 performs the first real address-space switch. After all firmware-backed
startup work is complete, `paging_root_set_activate_kernel_root` reruns the
M178 handoff preflight, revalidates the root set, generation, and sealed
candidate space under the shared lock with IF=0, then loads CR3 with the kernel
root (PCID 0, no-flush bit clear). If PGE was enabled, it toggles CR4.PGE
1->0->1 to flush firmware global entries; with PGE clear, the CR3 reload
already flushes all entries and the PGE bit is left untouched. It verifies the CR3 readback, publishes the
handoff (firmware root inactive, kernel root ACTIVE|KERNEL_COVERED, generations
advanced, space EVER_ACTIVATED), and requires full root-set validation against
the live CR3 before releasing the lock. In QEMU/OVMF the kernel idles on its own
root, and NMI, machine-check, and double-fault delivery all work after the
switch. AP startup, SMP TLB shootdown, and hardware qualification remain open.

## kernel-root inventory handoff preflight (Milestone 178)

M178 extends the sealed root inventory to represent a future kernel-owned
active root without weakening the initial firmware-root contract. Exactly one
active descriptor is accepted. The firmware root remains pinned to slot zero
while active; after a later handoff it can remain registered as inactive, while
a kernel-covered active descriptor may occupy any registered slot. The alias
guard scans either active-root kind and verifies the live CR3 identity.

After M176's software activation-readiness report is independently checked,
startup calls `paging_root_set_prepare_kernel_activation`. The read-only
preflight verifies the sealed root set and expected generation, the current
firmware-active root, and exactly one inactive candidate with matching root
physical/CR3 metadata and allocator-backed ownership provenance. It runs under
the shared mutation lock and BSP-only policy. It does not change root flags,
CR3, CR4, or TLB state; the firmware root remains active.

M178 prepares the root inventory for a future explicit activation transaction.
It does not perform a CR3 transition or claim physical-hardware activation.

## final allocator-RAM direct-map rewalk (Milestone 177)

M177 adds an independent final-boundary audit of every allocator-RAM direct-map
leaf. The installer verifies each publication, but its counters alone are not
treated as sufficient evidence after later build stages. The verifier checks
the immutable range plan, target root, committed leaf accounting and byte
total, then re-proves effective WB for each complete physical extent against
the live PAT/MTRR snapshot.

Every deterministic 4-KiB boundary leaf and 2-MiB interior leaf is re-walked.
Translations, page sizes, supervisor writable/NX permissions, PAT index zero,
and Global=0 must match. The verifier runs during the final build seal and
again immediately before activation readiness.

The direct-map leaves remain outside the generic per-root lifecycle ledger,
whose unmap path supports only 4-KiB leaves. M177 does not add a CR3 transition
or claim large-leaf unmap support. The candidate root remains inactive.

## startup activation-readiness gate (Milestone 176)

M176 connects the final software activation-readiness gate to the normal BSP
startup path. After M175 completes the private inactive-root build and
`address_space_build_seal`, startup calls
`address_space_build_prepare_activation`. The verifier revalidates the sealed
build, allocator and installer generations, active/candidate-root separation,
live CPU paging mode, cache policy, continuation RIP/RSP, GDT/IDT/TSS/IST
state, exception entry paths, and required candidate-root mappings. It then
seals the `PAGING_SPACE_INFO` lifecycle metadata and publishes an
`ADDRESS_SPACE_ACTIVATION_REPORT`.

Before reporting success, startup independently checks the report flags,
error, candidate root, address-space and allocator generations, activation
generation, and the required PCID-0 CR3 flush policy. Any mismatch emits the
available report/stage diagnostics and halts. The success marker explicitly
states that the candidate root remains inactive and that a flushing PCID-0
CR3 load is required before any future activation.

M176 also normalizes the descriptor transition state. The private GDT switch
clears inherited FS/GS selectors because bootstrap code does not use those
segments; their live base MSRs are captured separately. The kernel code/data
GDT descriptors and AP trampoline GDT descriptors pre-set the accessed bit so
hardware selector loads do not mutate descriptor bytes during the continuity
audit. The range verifier reloads effective PTE flags after inspecting the
leaf size before applying writable/NX checks.

The M176 gate is a software proof only. It does not execute
`paging_space_activate`, load the candidate root into CR3, invalidate TLB
entries, launch APs, or claim physical-hardware activation. The candidate root
remains inactive. No actual CR3 transition or TLB flush is performed.

GitHub Actions run #1096 (run ID `48997775468`) passed the complete required
native-validation workflow on commit
`c96886836922f4a317d43e54ca0eb538d0ee32ec`: source/ABI/build-manifest
audits, all host regression groups, native NASM assembly/link, OVMF/QEMU boot
through the M176 readiness success marker, NMI/vector-2, machine-check/vector-18,
double-fault/vector-8 via IST1, artifact collection, and final outcome
enforcement.

## complete boot-continuity address-space build in an inactive root (Milestone 175)

M175 extends the M174 allocator-RAM direct-map installation into a complete
candidate kernel address-space build. Startup now calls
`address_space_build_inactive` after the M173 mapping/unmapping smoke. The
builder first installs and verifies the allocator-RAM direct map, then installs
the boot-continuity identity ranges in the same private inactive root:
page-separated kernel header/text/rodata/data-BSS sections, boot information,
the retained UEFI memory-map buffer, ACPI Reclaim/NVS ranges, and the GOP
framebuffer. Normal RAM uses WB/PAT0; the framebuffer uses the verified UC
selector. Every boot-continuity leaf is re-walked for identity translation,
4-KiB page size, supervisor permissions, W^X policy, PAT selector, and
Global=0.

The builder validates mapping owners through a composite callback. M173
allocator-owned data pages are checked against the allocator owner ledger;
boot-continuity pages are checked against the immutable boot-map plan, including
the original cache-selector policy. Each boot-continuity extent is registered
in the sorted per-root lifecycle ledger, split at the mapping API's per-record
page limit. Before the boot-map commit begins, preflight includes the shared
table-allocation journal and final page-access registry capacity.

After every build attempt, startup refreshes the active-root page-access
registry for the inactive root, the four retained M173 smoke data pages, and
all still-owned page-table pages. It checks the final registry count and
allocator generation. The build seal validates both installers' complete leaf
accounting, re-walks the boot-continuity mappings, and records the sealed build
generation. The already-enrolled root-inventory descriptor is retained with
its original lock-independent table-owner callback.

The direct-map leaf extents are still not represented in the per-root
`PAGING_SPACE_INFO` mapping ledger, and the separate
`address_space_build_prepare_activation` transition-readiness gate is not
called. Thus the candidate root is populated and build-sealed but remains
inactive and is not activation-ready. No CR3 switch, TLB invalidation, AP
startup, or physical-hardware activation occurs.

M175 was merged to `main` at commit
`c53b4a5bf49bb0b4bef2d50f31b8769cd385866b`. PR workflow run
[#48930577909](https://github.com/Aurum15-gif/Project-Assembly/actions/runs/48930577909)
and push workflow run
[#48930394877](https://github.com/Aurum15-gif/Project-Assembly/actions/runs/48930394877)
passed all 17 native-validation steps, including source/ABI audits, host
regressions, NASM assembly/link, QEMU/OVMF boot with the complete inactive
address-space success marker, NMI, machine-check, double-fault/IST1, artifact
validation, and final outcome enforcement.
## allocator-RAM direct-map installation in an inactive root (Milestone 174)

M174 connects `direct_map_install` to startup after the M173 inactive-root
mapping/unmapping smoke. It builds the allocator-RAM map only in the private
inactive root, using 2-MiB leaves for aligned interiors and 4-KiB leaves at
extent boundaries. Every committed leaf is independently walked and checked
for exact translation, supervisor writable/NX permissions, PAT index zero,
and Global=0.

The allocator table-page journal is bounded by the 256-entry owner ledger.
Preflight checks estimated table pages against free pages, owner slots, journal
capacity, and final page-access registry capacity. A dedicated allocator-ledger
validator recognizes new table pages; writable active-root identity aliases
and effective-WB policy are proved before page-table pages are touched. After
every installer attempt, startup refreshes the active-root page-access registry
for the inactive root, retained M173 data pages, and all still-owned tables.
The registry count and allocator generation are checked. A failed refresh
invalidates the registry and marks the installer failed.

The direct-map planner remains `PLAN_ONLY`, and its leaves are not entered in
the per-root lifecycle ledger or active-root page-access registry. M174 does
not activate the candidate root or change CR3/TLB state. Physical-hardware
validation remains outstanding.

## disjoint inactive mapping ranges (Milestone 173)

M173 maps four allocator-owned data pages into two separate two-page virtual
ranges with a one-page unmapped hole between them. The ranges are registered
independently, producing two sorted ledger records. Independent walks verify
each physical translation and that the hole remains absent.

The first range is unmapped page-by-page. Its ledger row is removed while the
second range remains fully mapped and verifiable. The second range is then
unmapped page-by-page; its row trims before its final removal empties the
ledger and reclaims the shared child-table chain. All four caller-owned data
pages and the inactive root remain owned, and page-access metadata is refreshed
to the allocator's final generation. No CR3 switch, TLB invalidation, data-page
release, root activation, or AP startup occurs.



The M173 implementation passed GitHub Actions run #789 (run ID `48918647297`) on commit `1279d88b2c473d99d8e306f0cf5466ea5615f583`. The run passed source/ABI/build-manifest audits, boot and artifact regressions, transactional build tests, ACPI/PCIe/AML/UEFI inventory tests, allocator/paging/address-space reference tests, native NASM assembly/link, OVMF/QEMU startup with the disjoint-range markers, NMI vector 2, machine-check vector 18, double-fault vector 8 via IST1, and final validation-outcome enforcement.
## three-page ledger split and table reclamation (Milestone 172)

M172 mapped three contiguous 4-KiB pages into one inactive-root ledger row.
Removing the middle page split that row into two one-page rows. Removing the
left page trimmed the ledger again; removing the final right page emptied the
ledger and reclaimed exactly the child-table chain. The root and all three
caller-owned data pages remained owned. The page-access registry was refreshed
to the allocator's final generation. No CR3 switch, TLB invalidation, or AP
startup occurred.

The M172 implementation passed GitHub Actions run #773 on its implementation
commit and run #776 on its documentation-inclusive final head.

## two-page unmap and table reclamation (Milestone 171)

M171 extended the M170 two-page inactive-root mapping smoke through two
checked unmaps. The first removed the lower leaf while retaining the adjacent
sibling, trimmed the ledger to one page, and reclaimed no intermediate tables.
The second removed the last leaf, emptied the ledger, and reclaimed exactly
`PAGING_INFO.level_count - 1` child-table pages through the allocator-backed
LIFO release journal. The inactive root and both caller-owned data pages
remained owned; the page-access registry was refreshed to the final allocator
generation.

The active-root writable-alias verifier accepts verified 4-KiB, 2-MiB, and
1-GiB leaves while requiring exact frame translation and effective
supervisor-writable permissions. The target mapping being unmapped remains an
exact 4-KiB non-global leaf. The runtime path does not switch CR3, invalidate
TLBs, or activate the target root.

This milestone did not populate the complete kernel/boot/direct-map address
space, perform the full post-registration alias-guard scan, or run the full
address-space build/seal pipeline.

## two-page mapping in an inactive root (Milestone 170)

M170 extends the M169 single-page construction smoke by allocating one
contiguous two-page extent owned as `PAGE_OWNER_GENERIC` and mapping it at two
consecutive 4-KiB virtual addresses in the new inactive root. The smoke
preflights and commits each leaf separately. The first plan must identify the
missing intermediate path; the first full commit allocates, validates, and
zeros those page-table pages before publishing links. The adjacent second-page
plan must observe the existing parent chain, report a valid zero-table plan,
and commit through the existing 4-KiB path without allocating more tables.

Only after both PTE commits succeed does
`paging_space_register_verified` validate the physical owner and translation
of both pages and insert one sorted ledger record with a two-page extent.
Startup then independently walks both virtual pages, checks exact physical
translations and supervisor-RW/NX 4-KiB leaf attributes, and refreshes the
page-access registry to the final allocator generation. The root, each of the
two data pages, and every child table are registered only after a fresh active
identity-alias and WB-policy check.

The failure path releases the entire two-page data extent only when no leaf
has been committed. Once either leaf is published, the data extent and every
reachable table remain owned; the smoke does not attempt a partial free that
could leave a live PTE referring to released memory. The target root remains
inactive in every case.

This is still a narrowly scoped construction smoke, not a complete or
activation-ready address space. It does not populate kernel/boot mappings or a
direct map, perform the full post-registration alias-guard scan, run the full
address-space build/seal pipeline, or activate the root. No CR3 switch, TLB
invalidation, AP startup, or AP resource mapping occurs.

GitHub Actions run #674 (run ID `48912240051`) passed on implementation
commit `19321e219884a49f338a16aad416d2b7bcc932d9`. The run passed source and
ABI audits, host reference tests, native NASM assembly/link, OVMF/QEMU startup
with the two-page marker, NMI and machine-check delivery, double-fault/IST1
delivery, and final outcome enforcement.

## first verified mapping in an inactive root (Milestone 169)

M169 extends the M168 empty-root bootstrap by allocating one ordinary RAM page
and mapping it at one controlled 4-KiB virtual address in the new inactive
root. The existing read-only planner confirms the first missing path. The
transactional full-commit backend allocates and zeros every intermediate
page-table page, verifies allocator ownership and active writable WB aliases,
rechecks the live cache/MMIO policy, and publishes the parent links and leaf
PTE only after all fallible checks complete.

After commit, the address-space lifecycle API independently walks the target
root, verifies the target page's exact owner and supervisor-RW/NX permissions,
and inserts one sorted mapping-ledger record. Startup then re-walks the leaf
and re-bases the page-access registry to the final allocator generation,
registering the root, target page, and child tables only after their active
identity aliases and WB type are re-verified.

The result remains a construction smoke, not a completed kernel address space.
It installs one leaf only; it does not copy kernel/boot mappings, build a
direct map, perform a full post-registration alias-guard scan, run the full
address-space build/seal pipeline, or activate the root. No CR3 switch, TLB
invalidation, AP startup, or AP resource mapping occurs. If the PTE transaction
succeeds but later ledger verification fails, reachable pages stay allocated
and the root remains inactive rather than attempting unsafe partial rollback.

The complete hosted/native validation pipeline passed on the M169 code tree:
source and ABI audits, host reference tests, NASM assembly/link, OVMF/QEMU
boot, NMI and machine-check delivery, and the IST1 double-fault test.

## allocator-owned empty inactive root (Milestone 168)

M168 adds a bounded BSP startup smoke that creates one empty, private,
allocator-owned inactive page-table root. The allocator claims one page with
the PAGE_OWNER_PAGE_TABLE tag. Before reading or writing that physical page,
the smoke walks its actual active-root identity alias, checks an exact
physical translation, present/writable supervisor permissions, PAT selector
zero, and effective write-back (WB) cache policy. It then rebases the
page-access registry to the new allocator generation, registers that exact
alias, zeroes the page through page_access_zero_owned, and verifies all 512
root entries are zero.

The smoke constructs a separate PAGING_INFO snapshot for the new root, clears
the firmware-inherited identity-validation provenance bit, and registers an
inactive descriptor in the already sealed root inventory using allocator-backed
table-owner validation. It initializes a PAGING_SPACE_INFO and empty mapping
ledger for that root, then checks the root-inventory and space-ledger generation
and count postconditions.

This is intentionally an empty-root bootstrap, not a complete kernel address
space. It installs no mappings, allocates no child tables, does not execute the
full address-space build/seal pipeline, and does not perform an additional full
alias-guard scan of the newly registered root. The root is not activation-ready.
No CR3 switch, TLB operation, AP resource mapping, INIT/SIPI, or AP execution
occurs. The allocator APIs themselves remain metadata-only; the separate
bootstrap smoke accesses the root page only after the writable WB alias proof.

GitHub Actions run #645 (run ID 48906668501) passed on commit
aa97e6fcd127e1220229fbd1dd274abc96497b0d. All host-validation groups,
source/ABI audits, native NASM assembly/link, OVMF/QEMU boot, and NMI,
machine-check, and double-fault/IST1 delivery tests passed. The serial artifact
confirms the empty inactive-root success marker before the kernel idle-loop
marker. Native build and virtual boot were recorded as verified; physical
hardware remains untested.

## active-root rejection for inactive address spaces (Milestone 167)

M167 adds a live startup probe of the actual paging_space_init API. It supplies
two distinct PAGING_INFO records containing the same root physical address:
the active firmware CR3 root. The initializer must return
PAGING_SPACE_ERROR_ACTIVE_ROOT, leave the address-space info invalid with that
exact last-error code, and preserve every seeded field of the caller's mapping
storage. This proves that an alias-free metadata setup is still not enough to
misclassify the active root as an inactive address space.

The startup probe is deliberately negative. It exits at the active-root gate
before acquiring the paging mutation lock or initializing the mapping ledger.
It does not call map callbacks, write PTEs, allocate table pages, seal the
address space, change CR3, or enable AP startup. No inactive root is created
in this milestone; successful AP resource mapping remains future work.

GitHub Actions run #630 (run ID 48905013014) passed on commit
cea05364bc68b7a9d29bdda9f4685538d888483c. All host-validation groups,
source/ABI audits, native NASM assembly/link, OVMF/QEMU boot, and NMI,
machine-check, and double-fault/IST1 delivery tests passed. The QEMU serial
log contains the active-CR3 rejection marker before the kernel idle-loop
marker. Native build and virtual boot were recorded as verified.

## live AP page-access zero gate (Milestone 166)

M166 extends the live AP resource reservation smoke to exercise the physical
access safety boundary. After allocating the stack and offset-rounded
CPU-local extent, startup initializes an empty PAGE_ACCESS_INFO registry at
the current allocator generation and calls page_access_zero_owned for both
actual AP-owned extents. Both requests must fail with
PAGE_ACCESS_ERROR_NOT_MAPPED, preserve the allocator generation and owner
records, and leave the mapping count at zero. The smoke then releases both
extents and reinitializes the empty registry at the restored allocator epoch.

The test proves that physical ownership alone does not authorize dereferencing
or zeroing a page. No AP resource is mapped, read, written, zeroed, or launched.
Successful verified-alias registration and zeroing, AP mapping/initialization,
the lifecycle dispatcher, INIT/SIPI, AP-side execution, and CR3 activation
remain disconnected from startup.

GitHub Actions run #619 (run ID 48904078421) passed on commit
99cfac6d1211669712c34adbd8941b9e1b3f8921. All five host-validation groups,
native NASM assembly/link, OVMF/QEMU boot with both AP-resource smoke markers,
and NMI, machine-check, and double-fault/IST1 delivery passed. Final CI
outcome enforcement passed. This is BSP-side emulated fail-closed validation,
not successful AP page access, AP execution, or physical-hardware testing.

## live AP resource reservation smoke (Milestone 165)

M165 connects the BSP-side `ap_trampoline_resources_allocate` routine to the
live physical-page allocator during startup. A deliberately noncanonical
CPU-local request is first rejected without allocator or record mutation. The
valid request reserves a one-page stack and a two-page CPU-local extent: the
object is 4 KiB, but its virtual address begins at offset `0x123`, so the
allocator must claim two backing pages. The smoke verifies the READY resource
record, AP-specific owner tags, disjoint physical extents, generation/counter
deltas, then releases CPU-local and stack extents in reverse acquisition
order and checks the original free/owner counts and page totals are restored.

The test runs after the M164 allocator smoke and before `page_access_init`.
It exercises physical ownership metadata only: no AP page is mapped, read,
written, zeroed, or launched. The AP mapping/lifecycle dispatcher, INIT/SIPI,
AP-side execution, and CR3 activation remain disconnected from startup.
GitHub Actions run #605 (run ID 48903090439) passed on commit
`94e7715dbf6bf253157e1cc8a2af9007b3b70e87`. All five host-validation
groups, native NASM assembly/link, normal OVMF/QEMU boot with the AP-resource
smoke marker, and NMI, machine-check, and double-fault/IST1 delivery tests
passed. Final CI outcome enforcement passed. This is emulated BSP-side
resource-allocation validation only, not AP execution or physical-hardware
validation.

## live physical-page allocator runtime smoke (Milestone 164)

The M164 working branch adds a bounded boot-time exercise of the assembled
`page_allocator_allocate` and `page_allocator_release` APIs after the BSP mutation lock and root inventory
are initialized. The smoke rejects a non-power-of-two alignment without
publishing an output, allocates two contiguous pages at 2-MiB alignment,
checks the owner record and accounting generation, proves a mismatched owner
cannot release the extent, then releases and reallocates the same first-fit
base to verify coalescing. The test runs before `page_access_init` so the
registry captures the final allocator generation.

The smoke is metadata-only: it never dereferences, zeros, maps, or inspects the
returned physical pages; it does not change CR3 or TLB state.

GitHub Actions run #586 (run ID 48902002836) passed on implementation/test
commit `a06625a238b8d87006cee43343f9f571cbe4285c`. All five host-validation
groups, native NASM assembly/link, ordinary OVMF/QEMU boot with the allocator
smoke marker, and separate NMI, machine-check, and double-fault/IST1 delivery
tests passed. Final CI outcome enforcement passed. This is emulated runtime
validation only, not physical-hardware validation.


- Added `tools/create_publish_plan.py` and the explicit `make publish-plan` target. It requires a clean, named `work/milestone-N-name` branch, a matching local milestone tag at HEAD, and one matching GitHub fetch/push repository.
- The planner performs a bounded, read-only `git ls-remote --refs` query for only the intended branch and milestone tag. Missing refs are reported as exact refspecs; matching refs are marked already published.
- Existing remote branches at a different commit and existing milestone tags with different tag objects block the plan. Proposed pushes use `--atomic` and an empty `--force-with-lease=<exact-ref>:` expectation for every ref being created. The empty lease is create-only compare-and-swap protection: it rejects a ref that appears after the read-only probe and never authorizes replacing an existing ref. Wildcard, bulk-tag, and tag-replacement operations are not proposed.
- Local bare-remote integration tests execute the proposed command only against disposable repositories: the empty-remote publish succeeds; a branch created at an ancestor after planning is not advanced; and a conflicting tag appearing after planning prevents partial branch publication.
- The output is a proposed command for human review only. It does not test write permission, execute `git push`, update refs, or alter Git configuration. The default publication preflight remains offline.
- The checkout's current `origin` still points to a local repository bundle, so `make publish-plan` stops before network access. No hosted workflow or native build is claimed.

## conservative exact-ref publication planning (Milestone 102)

- Added `tools/create_publish_plan.py` and the explicit `make publish-plan` target with clean-tree, named-branch, matching-tag, and GitHub-remote checks.
- Added a bounded read-only query for only the current milestone branch and tag. Conflicting existing refs block; the command is a human-reviewed proposal and is never executed by the planner.

## optional GitHub remote read-access preflight (Milestone 101)

- Extended `tools/check_publish_readiness.py` with an opt-in `--check-remote` mode and `make publish-preflight-remote` target. The default `make publish-preflight` remains offline.
- The opt-in target performs a bounded, read-only `git ls-remote --heads` query only after validating that fetch and push URLs identify the same GitHub repository. It disables terminal prompting, uses SSH batch mode, and redacts subprocess errors and raw URLs.
- A successful probe confirms remote read access only. It does not prove push permission, dispatch a workflow, change Git configuration, commit, or push.

## independent native build gate aggregation (Milestone 99)

- Native build is attempted even when an earlier host-side regression group fails, unless the workflow is cancelled. QEMU boot remains conditional on successful native build, and the always-run final outcome checker keeps the overall workflow failed when a required gate fails.
- The full five bounded host validation groups and the full boot group passed on the M99 tree. Local doctor/native preflight remained blocked because NASM, QEMU, and OVMF are unavailable.

## native validation report and artifact provenance (Milestone 98)

- The hosted native-validation workflow runs `tools/native_validation_report.py` with `if: always()` and records each prerequisite, host-test, native-build, and QEMU step outcome, tool versions, OVMF discovery, serial-log classification, and SHA-256 hashes for expected build/boot artifacts.
- The report writes JSON and Markdown, appends a GitHub Actions job summary, rejects artifacts reached through symlinks outside the build directory, and marks native build/virtual boot verified only when the corresponding workflow step and output evidence both succeed.
- CI artifact upload includes the AP trampoline image, both kernel maps, and the always-run report alongside the loader, kernel, relocation ELF, and boot logs.

## CI uses the guarded native toolchain bootstrap (Milestone 97)

- The GitHub Actions workflow uses the fail-closed bootstrap rather than direct APT install commands. The bootstrap checks package candidates, and `make doctor` recommends the guarded install path.
- Hosted workflow source contracts and the bounded host validation groups were checked. The workflow has not yet been executed on a hosted runner in this local session.

## OVMF file-identity preflight (Milestone 94)

- The shared firmware resolver and direct QEMU harness verify that OVMF_CODE and OVMF_VARS name distinct filesystem objects, not merely different path strings. This catches hard-link aliases in addition to symlinks and fails closed when file identity cannot be checked.
- Automatic discovery skips aliased pairs; explicit configuration and direct `run_boot_test` calls reject them before QEMU launch.
- Added regressions for explicit and automatic hard-link aliases, direct harness rejection, and unavailable file-identity checks.

## isolated QEMU firmware-variable overlays (Milestone 93)

- `tools/qemu_boot_test.py` copies the writable OVMF VARS template into a uniquely named temporary directory for each QEMU run. The overlay exists only for the lifetime of the boot test and is removed on success, fatal-marker detection, timeout, early QEMU exit, and launch failure.
- The boot-test harness no longer writes a fixed `OVMF_VARS.boot-test.fd` file. Regression checks prove the original VARS template remains byte-for-byte unchanged, a pre-existing file at the former fixed path is preserved, the temporary overlay contains the template bytes, and its directory is removed after the run.
- Focused harness tests: 17 PASS; environment tests: 8 PASS. This is host-side tooling hardening, not native boot validation.

## paired OVMF preflight (Milestone 92)

- Added a shared `tools/ovmf_firmware.py` resolver used by both `make doctor` and `tools/qemu_boot_test.py`. Automatic discovery selects only complete CODE/VARS pairs from the same known firmware variant and directory; it cannot combine an ordinary CODE image with a 4-MiB VARS template.
- Explicit OVMF configuration must supply both files. Both files must be readable, nonempty, and backed by distinct filesystem objects. Path aliases and hard links are rejected; inability to verify file identity blocks VM readiness rather than silently falling back to unrelated firmware.
- Added regression coverage for mixed variants, partial overrides, empty files, explicit invalid paths, and shared resolver use.

## concrete AP resource lifecycle dispatcher (Milestone 90)

- Added a fixed 112-byte `AP_TRAMPOLINE_RESOURCE_LIFECYCLE_ADAPTER` and exported `ap_trampoline_resources_lifecycle_dispatch` as the concrete implementation for the 128-byte lifecycle journal callback.
- The dispatcher binds the callback cookie and function address to the exact adapter bundle; verifies root, request, resource, mapping, context, APIC topology, generation, storage-disjointness, and nested teardown/finalizer identities; and calls the existing allocation, map/recovery, bind, initialize, retire, unmap, teardown, and release APIs.
- Mapping completion requires every AP stack and CPU-local page to be independently proven by its exact one-page lifecycle-ledger row and the caller's `verify_page` callback. Teardown revalidates an authoritative never-used-this-root proof on every operation, checks exact PTE/ledger agreement for unmaps, drains additional ledger-backed 4-KiB mappings with the existing bounded teardown controller, confirms the root is DESTROYED and absent from the root inventory, then releases CPU-local pages before stack pages.
- Added `page_access_free_contains` so release recovery distinguishes a complete coalesced free extent, an exactly owned extent, and conflicting/partial allocator state. A page release is retried only while the complete owner record remains; it is ALREADY only when the entire extent is free.
- Added 16 dispatcher source-contract tests, free-ledger reference coverage, and a local-helper return-boundary correction to the ABI audit. All five bounded host groups pass independently. The audit checks 39 NASM source/object pairs, one standalone image, three linker invocations, 129 exports, 107 call-entry stack checks, and 40 assembly sources for local-label scope.
- Root teardown does not handle huge or untracked residual leaves. Such leaves block finalization and keep AP data pages owned. The launch proof callback and stable control metadata remain caller responsibilities. Startup is not connected to the dispatcher.
- These are reference and static source-contract checks; they do not execute NASM. NASM, QEMU, and OVMF are unavailable, so no native assembly, kernel link, firmware boot, or hardware validation is claimed. AP startup, INIT/SIPI, CR3 activation, TLB invalidation, and multicore execution remain disabled.

## AP resource lifecycle coordinator (Milestone 89)

- Added the fixed 128-byte per-AP lifecycle journal and 24-byte callback context, with exported begin, begin-teardown, and step entry points. Creation and reverse-order teardown use durable phase, page-index, completion-mask, and generation state. Callback outcomes are DONE, ALREADY, RETRY, UNCERTAIN, and FATAL.
- Teardown is accepted only for an AP proven never launched on the target root. It retires the root, unmaps CPU-local then stack pages, finalizes the root and guard, and releases physical pages only after the root is DESTROYED.
- Added the Python reference lifecycle model and 25 tests. Milestone 90 supplies the concrete dispatcher described above.

## AP stack guard-page reservations (Milestone 88)

- Added a root-scoped guard reservation registry. Each AP stack reserves one unmapped 4-KiB virtual page immediately below the stack, keyed by root, APIC ID, launch generation, and canonical-address width. The 4-KiB/2-MiB mapping planner and independent mapping-ledger registration both reject guard overlap.
- Guard reservations persist through successful mapping and recovery. Release requires stack PTE and lifecycle-ledger absence; retired-root finalization removes the reservation only after the root is empty, RETIRING, and SMP-quiescent. The 28-case guard suite and all five bounded host groups passed at that checkpoint.

## AP mapping transaction recovery (Milestone 86)

- Added separate recovery entry points for uncertain page mappings, committed-but-unledgered pages, and rollback-required transactions. They share full request/root, generation, extent, storage-disjointness, and capacity validation. Mapping recovery retries only after independent verification proves a pending target slot absent; ledger recovery retries only the pending ledger insertion and never remaps; rollback recovery resumes reverse-order removal of transaction-owned pages.
- Fixed recovery capacity accounting and stack-frame restoration. The 94-case focused mapping suite and all five bounded host groups passed at the Milestone 86 checkpoint. Native assembly/link and firmware boot remained unavailable.

## transactional AP resource allocation (Milestone 80)

- Added a fixed 96-byte per-AP resource record and a BSP-side transactional allocator for a contiguous 4–64 KiB stack and 1–16 KiB CPU-local extent, using dedicated physical-page owner tags. The allocator receives the AP request and includes the CPU-local virtual start offset when calculating the exact number of backing pages.
- The allocator verifies the global mutation-lock/IF=0 contract, free-list and owner capacity, metadata non-overlap, and generation headroom before claiming pages. If the CPU-local claim fails, it releases the stack claim; rollback failures are preserved as `ROLLBACK_REQUIRED` instead of hiding the outstanding ownership.
- Added a binder that matches the resource record to the AP request, confirms complete owner-ledger coverage, and installs the allocator generation and exact physical bases/sizes into the 128-byte validation context. It invokes the full target-root validator, which checks each virtual page against the matching allocated physical page and restores prior context values on failure.
- `AP_TRAMPOLINE_VALIDATE_CONTEXT` is 128 bytes; the existing 128-byte launch request is unchanged. The resource allocator/binder object is linked into both kernel outputs.
- At this milestone the allocator reserved physical pages only. Later milestones added mapping, recovery, and opt-in initialization; startup remains disconnected from these AP lifecycle calls.

## UEFI low-memory AP trampoline handoff (Milestone 76)

- The UEFI loader opens the separately packaged `EFI/PROJECT/APTRAMP.BIN`, allocates one `EfiLoaderData` page with `AllocateMaxAddress`, and requires its physical base to be page-aligned in `0x1000..0xFF000` (the complete page remains below 1 MiB).
- The loader accumulates short reads to exactly 4096 bytes, probes one extra byte to reject oversized files, validates the fixed v1 image header and canonical EMPTY mailbox, then publishes the trampoline physical base and size in BootInfo protocol v2.
- The low page is explicitly recorded as a boot-owned memory reservation and excluded from the prospective conventional-memory allocation plan. The kernel rejects malformed or out-of-range trampoline metadata.
- This milestone only loads and reserves the image. It does not prepare the launch mailbox, create an AP stack, map the AP transition environment, write APIC registers, send INIT/SIPI, or bring an AP online. NASM and firmware/emulator execution remain required before relying on the code.
- **Current limit:** Project Assembly remains BSP-only. APIC ICR transport, AP IDT vector handling, permanent per-CPU GDT/TSS/IDT setup, AP admission, TLB shootdowns, and SMP hardware validation remain future work.

## retired-root finalization gate (Milestone 71)

Added `paging_root_set_finalize_retired` for empty, retired, inactive roots. It requires an empty mapping ledger, zero known detached-table release failures, and exactly zero in all 512 root entries. The root remains registered while its allocator release callback runs; a failed release preserves the root, while success removes its descriptor and marks the address space DESTROYED. Caller-owned metadata is not freed.

## boot-time page-table root inventory (Milestone 69)

- Added `paging_root_set_init_active`, which records the inherited CR3 root only after validating its live paging snapshot and proving that its table pages belong to a complete, non-overlapping UEFI LoaderData/BootServicesData inventory with WB attributes.
- Startup runs the alias guard's validate-only operation across the complete inherited page-table tree. The root set becomes COMPLETE|SEALED only after the full walk succeeds; only then is the empty MMIO registry initialized. Any failure leaves the root inventory and MMIO registry unavailable.
- Added inactive-root registration and inactive-only removal under the shared page-table mutation lock. Fully built roots are registered before `address_space_build_seal` publishes the build seal; metadata and callbacks must remain stable until successful unregistration.
- Root validation checks `PAGING_INFO` storage intervals, prevents metadata overlap with the root-set header/descriptor array or other records, validates four-/five-level and LA57 agreement, and checks NXE/PCID/WP/global-page metadata against captured control-register state. Initialization is one-shot and refuses nonzero prior state.
- Added `docs/PAGING_ROOT_SET.md` and 29 Python reference/source-contract tests. The root set is still firmware-root-active only: no CR3 switch, ECAM claim/mapping, PCI configuration access, or device MMIO is enabled. The lifecycle lock remains BSP-only; root activation and SMP/AP synchronization are future work. NASM assembly/link and QEMU/OVMF boot remain required validation gates.

## PCIe ECAM resource authorization (Milestone 66)

- Added `pcie_ecam_authorize_resource`, which orders the full-aperture CPU physical-address/PAT[3]=UC preflight, strict single-descriptor UEFI MMIO ownership proof, alias-guard callback, and exclusive `MMIO_RESOURCE_KIND_ECAM` registry claim.
- The authorization transaction validates fixed-record and dynamic inventory extents, enforces non-overlapping input/output storage, holds the alias guard while installing the registry claim, and releases the guard after both successful and failed claims.
- A successful call returns a generation-protected MMIO registry handle. It does not install a page-table mapping, dereference ECAM, or access PCI configuration space; the handle is ownership bookkeeping, not mapping permission.
- Added `docs/PCIE_ECAM_AUTHORIZATION.md` and 24 Python transaction/source-contract tests. Native NASM assembly/link and QEMU/OVMF boot remain separate required validation gates.

## exclusive physical-MMIO resource registry (Milestone 65)

- Added a bounded, caller-storage-backed MMIO registry with 64 slots maximum. It provides initialization, exclusive page-aligned physical-range claims, owner/generation-checked release, and a full integrity validator.
- Claims use an atomic compare-exchange spin lock, reject all overlapping intervals (including same-owner duplicates), permit adjacent half-open intervals, and publish monotonically increasing 64-bit generations. Generation wrap is refused.
- Release requires the exact slot/generation/owner token, clears the record and caller token, and rejects replayed or stale handles. The integrity validator checks active counts, zeroed free records, range validity, unique generations, and pairwise non-overlap.
- The registry is linked into both kernel outputs but is not initialized or called by startup. It does not establish MMIO provenance, install mappings, change memory types, or access device registers. ECAM users must first pass the CPU-width, UC-policy, and UEFI-resource-ownership gates and still prevent conflicting page-table aliases.
- Added `docs/MMIO_RESOURCE_REGISTRY.md` and 22 Python reference/source-contract tests. Native NASM assembly/link and QEMU/OVMF boot remain separate required validation gates.

## PCIe ECAM UEFI MMIO ownership preflight (Milestone 64)

- Added `pcie_ecam_validate_resource_ownership`, a fail-closed cross-check between one MCFG allocation and the complete UEFI physical-memory inventory. It requires a single `EFI_MEMORY_MAPPED_IO` descriptor to contain the entire aperture, requires the descriptor to advertise UC without WB, and rejects all other descriptor overlaps and all four boot-reservation intersections.
- The ownership preflight rejects partial or truncated memory/MCFG inventories and malformed descriptor/reservation metadata. Adjacent descriptors are not merged to claim an aperture.
- This is a firmware memory-map provenance check, not a live resource allocator: it does not inspect PCI host-bridge resource windows, reserve the range, install page tables, verify resulting translations, or access ECAM. It is linked but not called by startup.
- Added 32 reference/source-contract tests for single-owner containment, alias conflicts, partial/split ownership, cache attributes, reservation overlaps, and malformed metadata.

## PCIe ECAM UC aperture-policy preflight (Milestone 63)


## M191 — retain first AP execution resources at startup

The BSP now reserves a persistent 16-KiB AP stack and a 128-byte CPU-local
extent for the first enabled non-BSP MADT processor. The real allocator runs
under the owner-verified mutation lock before the verified page-access registry
captures the allocator generation. Startup independently validates the READY
resource record, page counts, allocator epoch, and exact PAGE_OWNER_AP_STACK
and PAGE_OWNER_AP_CPU_LOCAL owner-ledger rows. QEMU requires the resource APIC
ID to match the subsequent INIT target. No page is mapped, zeroed, or launched;
the AP remains offline. Native validation and QEMU results are recorded in the
M191 progress note after CI completes.


## M192 — map and initialize AP startup resources

After M191 reserves the first enabled non-BSP processor's physical resources,
BSP startup now maps its four-page stack and CPU-local page into the private
inactive kernel root. The mapping adapter commits one absent 4-KiB leaf at a
time, independently walks each committed translation, enforces supervisor
RW/NX and effective WB policy, and publishes one verified lifecycle row per
page. Startup selects the CPU-local VA from a bounded 1-MiB high-half window
after checking the target PTE, guard registry, and lifecycle ledger; the
object's 0x123 offset is preserved. The page immediately below the stack is
retained as an unmapped guard.

The startup refreshes the page-access registry after page-table allocations,
then initializes both extents through independently verified writable-WB
aliases in the still-active UEFI root. The initializer's exact owner, alias,
generation, and zeroing checks establish completion. The resource allocator
epoch check now accepts monotonic generation advancement while still
revalidating exact owner claims.
The QEMU progress gate requires the mapped APIC ID to match both reservation
and INIT. No AP entry is bound, no mailbox is prepared, and no SIPI or AP
admission occurs.


## M193 — bind AP resources to a real entry and publish READY

The first enabled non-BSP processor's reserved stack and CPU-local extent are
bound to the kernel-owned `ap_entry` landing point. The full executable code
interval is validated against the firmware kernel-image reservation, while
stack and CPU-local pages retain allocator owner-ledger proofs. Startup maps the
low SIPI image page executable in the target root, validates the request and
root translations, and publishes the READY mailbox only after all bindings
succeed. QEMU requires the READY mailbox APIC ID to match the resource
reservation and INIT target. The AP remains waiting for SIPI at this milestone.



## M195 — install permanent per-CPU AP descriptors

The first SIPI-launched AP now builds a private GDT and TSS in its 256-byte CPU-local allocation. RSP0 points to the top of the retained 16-KiB AP stack; IST1, IST2, and IST3 point to three disjoint 4-KiB stack slices below it. The AP reloads its code/data selectors, loads its TSS, and loads the shared immutable 256-entry IDT locally. It reads back GDTR, TR, the TSS busy bit, and IDTR before publishing descriptor-ready and ARRIVED. BSP validates descriptor-ready before accepting the AP's APIC ID and launch/root generations. The AP remains offline with interrupts disabled; local cache qualification, scheduler initialization, online admission, and remote TLB shootdown remain outstanding.


## M196 — require AP-local cache qualification before ARRIVED

BSP now supplies separate AP scratch records for CPU_INFO, PAGING_INFO, CACHE_POLICY_INFO, variable-MTRR ranges, and raw variable-MTRR MSR pairs. Before sending SIPI, it snapshots the exact BSP variable-MTRR base/mask values, initializes the local-cache context, and retains the owner-verified global mutation lock across AP startup. After installing its private descriptors, the AP calls `ap_trampoline_validate_local_cache`. With caching disabled, it installs the BSP's validated PAT, fixed/variable MTRRs, and default type, flushes caches, enables normal caching, and flushes local translations. It then captures CPU features, active paging, PAT, and MTRRs on the executing AP, compares the result to the BSP snapshot, and re-runs the complete code, trampoline, stack, CPU-local mapping, permission, effective-WB, and allocator-ownership checks against those local snapshots. The AP checks that the BSP still owns the global lock before and after validation. It publishes CACHE_READY only after the full proof succeeds; failure publishes CACHE_FAILED and parks. ARRIVED is published only after CACHE_READY and descriptor-ready. BSP accepts only the matching cache-qualified tuple and releases the mutation lock after acceptance. The AP remains offline with IF clear; scheduler initialization, online admission, and remote TLB shootdown remain outstanding.


## M197 — initialize AP-local scheduler context before admission

After AP-local descriptor installation and PAT/MTRR qualification, the AP
calls `kernel_scheduler_ap_init` with its CPU-local record. The initializer
requires IF clear, cache-ready and descriptor-ready prerequisites, an EMPTY
scheduler context, and a nonzero aligned retained stack. It records the AP
idle-entry address and stack top, leaves the current-thread pointer null and
tick count zero, and publishes READY with the OFFLINE flag. A failed
precondition publishes a FAILED state and error code; BSP detects failure
while waiting for AP startup. Before accepting ARRIVED, BSP verifies the
scheduler state, offline flag, idle entry, stack, zero tick/current-thread
fields, and matching APIC ID. The QEMU boot gate requires the BSP-confirmed
AP-local scheduler marker and checks that its APIC ID matches ARRIVED. No
scheduler timer is routed to the AP, it remains absent from the online CPU
inventory, and it stays parked with IF clear. Per-CPU dispatch, online
admission, and remote TLB shootdown remain outstanding.


## M198 — build and enter the AP-local initial idle thread

After M197 scheduler-context preparation, `kernel_scheduler_ap_init` now
constructs a complete 176-byte normalized `IRQ_FRAME` at `stack_top - IRQ_FRAME_size`, in the AP's ordinary RSP0 stack slice above the three IST
slices. The frame targets `kernel_scheduler_ap_idle`, passes the CPU-local
record in RDI, restores kernel CS/SS, starts with IF clear, and uses
`stack_top - 8` as its initial RSP. AP entry publishes ARRIVED, restores all
GPRs from this frame, skips the vector/error slots, and enters the idle thread
with IRETQ. The idle entry checks READY, publishes RUNNING, and parks using
CLI/HLT; it does not enable interrupts, receive a timer, or join the online
CPU inventory. BSP waits with a bounded budget for RUNNING and validates the
frame address, entry RIP, argument, selectors, RFLAGS, and stack pointer before
accepting AP startup. The QEMU serial gate requires the idle-thread marker and
checks its APIC ID against the matching resource, INIT, mailbox, ARRIVED, and
scheduler-context IDs. Native validation run #2913 passed all audits, host
tests, native build, QEMU UEFI boot, NMI, machine-check, double-fault/IST1,
and final enforcement. AP online admission, local timer delivery, preemptive
per-CPU dispatch, and remote TLB shootdown remain outstanding.


## M199 — admit the first AP online after TLB transport readiness

M199 enables and verifies the AP-local APIC software interface (including per-CPU x2APIC mode when required), installs the immutable BSP TLB-IPI sender before admission, and has the AP call `paging_smp_cpu_online` with IF clear and its active kernel root. The SMP layer publishes the AP CPU record ONLINE under the owner-aware mutation lock; the AP then enables interrupts and reports readiness. BSP verifies the matching APIC ID and online_count == 2. Native validation run #2925 passed all audits, host tests, native build, QEMU UEFI boot, NMI, machine-check, double-fault/IST1, and final enforcement. The AP still has no timer or preemptive dispatch.

## M204 — map, launch, admit, and schedule every enabled AP

M204 consumes the MADT-indexed resource reservations from M203. It maps and
initializes each AP's six-page stack and CPU-local extent in the inactive
kernel root, retaining one unmapped guard page per stack. After the BSP
activates the sealed root, it launches each AP serially through the
single-flight trampoline mailbox. Each AP publishes cache/descriptor-qualified
ARRIVED and scheduler RUNNING before the BSP clears and reuses the mailbox.
All APs remain offline with IF clear during the launch batch.

After the write-once TLB-IPI transport is installed, the BSP requests admission
on each AP. Each CPU publishes ONLINE and enables interrupts only after its
private online transition. BSP then performs a bounded GLOBAL TLB shootdown
and verifies every AP's matching request/acknowledgement generation and the
empty global pending barrier. Only then does the BSP open each AP-local
preemptive dispatcher. The QEMU gate requires a real local timer tick, both
private AP worker threads, and at least two scheduler switches on every AP
before BSP scheduler startup.

Native validation run #2982 passed all 17 required gates. The four-vCPU
QEMU serial log confirmed APIC IDs 1, 2, and 3 each reserved, mapped,
launched, arrived, entered idle, joined the online set, acknowledged the
global TLB shootdown, received local timer interrupts, and ran both worker
threads. Their observed switch counts were 88, 85, and 48 respectively.
NMI, machine-check, and double-fault/IST1 delivery also passed. Stage 3's
done-when condition is therefore satisfied (all four QEMU vCPUs online and
running threads).
