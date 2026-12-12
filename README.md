# Project Assembly

Project Assembly is a custom x86-64 desktop operating-system project. Its current source contains an early UEFI bootloader, a minimal kernel, and progressively developed firmware, memory-management, and hardware-inventory foundations.

## Current milestone — firmware isolation after activation (Milestone 181)

Running on its own root, the kernel verifies that the retired firmware root
page's old identity address and the null page are not present in its address
space. This checks those two aliases; it does not claim that every former
firmware page-table page is inaccessible through all possible aliases.

## Previous milestone — post-activation kernel-root self-walk (Milestone 180)

After the M179 CR3 handoff, the kernel walks its own live page tables. The new
`direct_map_resolve_table` resolver reaches table pages only through the
high-half direct map, and only when the live CR3 is the root that map was
installed into. The walk proves kernel code is identity-mapped read/execute,
the live stack is read/write and NX, and the root table's direct-map alias
translates back to the root page. A source check now rejects exported code
placed outside `.text`, the mistake this milestone's first boot exposed.

## Previous milestone — BSP kernel-root CR3 activation (Milestone 179)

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

## Previous milestone — kernel-root inventory handoff preflight (Milestone 178)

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

## Previous milestone — final allocator-RAM direct-map rewalk (Milestone 177)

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

## Previous milestone — startup activation-readiness gate (Milestone 176)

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

## Previous milestone — complete boot-continuity address-space build in an inactive root (Milestone 175)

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
## Previous milestone — allocator-RAM direct-map installation in an inactive root (Milestone 174)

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

## Previous milestone — disjoint inactive mapping ranges (Milestone 173)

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
## Previous milestone — three-page ledger split and table reclamation (Milestone 172)

M172 mapped three contiguous 4-KiB pages into one inactive-root ledger row.
Removing the middle page split that row into two one-page rows. Removing the
left page trimmed the ledger again; removing the final right page emptied the
ledger and reclaimed exactly the child-table chain. The root and all three
caller-owned data pages remained owned. The page-access registry was refreshed
to the allocator's final generation. No CR3 switch, TLB invalidation, or AP
startup occurred.

The M172 implementation passed GitHub Actions run #773 on its implementation
commit and run #776 on its documentation-inclusive final head.

## Previous milestone — two-page unmap and table reclamation (Milestone 171)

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

## Previous milestone — two-page mapping in an inactive root (Milestone 170)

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

## Previous milestone — first verified mapping in an inactive root (Milestone 169)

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

## Previous milestone — allocator-owned empty inactive root (Milestone 168)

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

## Previous milestone — active-root rejection for inactive address spaces (Milestone 167)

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

## Previous milestone — live AP page-access zero gate (Milestone 166)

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

## Previous milestone — live AP resource reservation smoke (Milestone 165)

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

## Previous milestone — live physical-page allocator runtime smoke (Milestone 164)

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

## Previous milestone — conservative exact-ref publication planning (Milestone 102)

- Added `tools/create_publish_plan.py` and the explicit `make publish-plan` target with clean-tree, named-branch, matching-tag, and GitHub-remote checks.
- Added a bounded read-only query for only the current milestone branch and tag. Conflicting existing refs block; the command is a human-reviewed proposal and is never executed by the planner.

## Previous milestone — optional GitHub remote read-access preflight (Milestone 101)

- Extended `tools/check_publish_readiness.py` with an opt-in `--check-remote` mode and `make publish-preflight-remote` target. The default `make publish-preflight` remains offline.
- The opt-in target performs a bounded, read-only `git ls-remote --heads` query only after validating that fetch and push URLs identify the same GitHub repository. It disables terminal prompting, uses SSH batch mode, and redacts subprocess errors and raw URLs.
- A successful probe confirms remote read access only. It does not prove push permission, dispatch a workflow, change Git configuration, commit, or push.

## Previous milestone — independent native build gate aggregation (Milestone 99)

- Native build is attempted even when an earlier host-side regression group fails, unless the workflow is cancelled. QEMU boot remains conditional on successful native build, and the always-run final outcome checker keeps the overall workflow failed when a required gate fails.
- The full five bounded host validation groups and the full boot group passed on the M99 tree. Local doctor/native preflight remained blocked because NASM, QEMU, and OVMF are unavailable.

## Previous milestone — native validation report and artifact provenance (Milestone 98)

- The hosted native-validation workflow runs `tools/native_validation_report.py` with `if: always()` and records each prerequisite, host-test, native-build, and QEMU step outcome, tool versions, OVMF discovery, serial-log classification, and SHA-256 hashes for expected build/boot artifacts.
- The report writes JSON and Markdown, appends a GitHub Actions job summary, rejects artifacts reached through symlinks outside the build directory, and marks native build/virtual boot verified only when the corresponding workflow step and output evidence both succeed.
- CI artifact upload includes the AP trampoline image, both kernel maps, and the always-run report alongside the loader, kernel, relocation ELF, and boot logs.

## Previous milestone — CI uses the guarded native toolchain bootstrap (Milestone 97)

- The GitHub Actions workflow uses the fail-closed bootstrap rather than direct APT install commands. The bootstrap checks package candidates, and `make doctor` recommends the guarded install path.
- Hosted workflow source contracts and the bounded host validation groups were checked. The workflow has not yet been executed on a hosted runner in this local session.

## Previous milestone — OVMF file-identity preflight (Milestone 94)

- The shared firmware resolver and direct QEMU harness verify that OVMF_CODE and OVMF_VARS name distinct filesystem objects, not merely different path strings. This catches hard-link aliases in addition to symlinks and fails closed when file identity cannot be checked.
- Automatic discovery skips aliased pairs; explicit configuration and direct `run_boot_test` calls reject them before QEMU launch.
- Added regressions for explicit and automatic hard-link aliases, direct harness rejection, and unavailable file-identity checks.

## Previous milestone — isolated QEMU firmware-variable overlays (Milestone 93)

- `tools/qemu_boot_test.py` copies the writable OVMF VARS template into a uniquely named temporary directory for each QEMU run. The overlay exists only for the lifetime of the boot test and is removed on success, fatal-marker detection, timeout, early QEMU exit, and launch failure.
- The boot-test harness no longer writes a fixed `OVMF_VARS.boot-test.fd` file. Regression checks prove the original VARS template remains byte-for-byte unchanged, a pre-existing file at the former fixed path is preserved, the temporary overlay contains the template bytes, and its directory is removed after the run.
- Focused harness tests: 17 PASS; environment tests: 8 PASS. This is host-side tooling hardening, not native boot validation.

## Previous milestone — paired OVMF preflight (Milestone 92)

- Added a shared `tools/ovmf_firmware.py` resolver used by both `make doctor` and `tools/qemu_boot_test.py`. Automatic discovery selects only complete CODE/VARS pairs from the same known firmware variant and directory; it cannot combine an ordinary CODE image with a 4-MiB VARS template.
- Explicit OVMF configuration must supply both files. Both files must be readable, nonempty, and backed by distinct filesystem objects. Path aliases and hard links are rejected; inability to verify file identity blocks VM readiness rather than silently falling back to unrelated firmware.
- Added regression coverage for mixed variants, partial overrides, empty files, explicit invalid paths, and shared resolver use.

## Previous milestone — concrete AP resource lifecycle dispatcher (Milestone 90)

- Added a fixed 112-byte `AP_TRAMPOLINE_RESOURCE_LIFECYCLE_ADAPTER` and exported `ap_trampoline_resources_lifecycle_dispatch` as the concrete implementation for the 128-byte lifecycle journal callback.
- The dispatcher binds the callback cookie and function address to the exact adapter bundle; verifies root, request, resource, mapping, context, APIC topology, generation, storage-disjointness, and nested teardown/finalizer identities; and calls the existing allocation, map/recovery, bind, initialize, retire, unmap, teardown, and release APIs.
- Mapping completion requires every AP stack and CPU-local page to be independently proven by its exact one-page lifecycle-ledger row and the caller's `verify_page` callback. Teardown revalidates an authoritative never-used-this-root proof on every operation, checks exact PTE/ledger agreement for unmaps, drains additional ledger-backed 4-KiB mappings with the existing bounded teardown controller, confirms the root is DESTROYED and absent from the root inventory, then releases CPU-local pages before stack pages.
- Added `page_access_free_contains` so release recovery distinguishes a complete coalesced free extent, an exactly owned extent, and conflicting/partial allocator state. A page release is retried only while the complete owner record remains; it is ALREADY only when the entire extent is free.
- Added 16 dispatcher source-contract tests, free-ledger reference coverage, and a local-helper return-boundary correction to the ABI audit. All five bounded host groups pass independently. The audit checks 39 NASM source/object pairs, one standalone image, three linker invocations, 129 exports, 107 call-entry stack checks, and 40 assembly sources for local-label scope.
- Root teardown does not handle huge or untracked residual leaves. Such leaves block finalization and keep AP data pages owned. The launch proof callback and stable control metadata remain caller responsibilities. Startup is not connected to the dispatcher.
- These are reference and static source-contract checks; they do not execute NASM. NASM, QEMU, and OVMF are unavailable, so no native assembly, kernel link, firmware boot, or hardware validation is claimed. AP startup, INIT/SIPI, CR3 activation, TLB invalidation, and multicore execution remain disabled.

## Previous milestone — AP resource lifecycle coordinator (Milestone 89)

- Added the fixed 128-byte per-AP lifecycle journal and 24-byte callback context, with exported begin, begin-teardown, and step entry points. Creation and reverse-order teardown use durable phase, page-index, completion-mask, and generation state. Callback outcomes are DONE, ALREADY, RETRY, UNCERTAIN, and FATAL.
- Teardown is accepted only for an AP proven never launched on the target root. It retires the root, unmaps CPU-local then stack pages, finalizes the root and guard, and releases physical pages only after the root is DESTROYED.
- Added the Python reference lifecycle model and 25 tests. Milestone 90 supplies the concrete dispatcher described above.

## Previous milestone — AP stack guard-page reservations (Milestone 88)

- Added a root-scoped guard reservation registry. Each AP stack reserves one unmapped 4-KiB virtual page immediately below the stack, keyed by root, APIC ID, launch generation, and canonical-address width. The 4-KiB/2-MiB mapping planner and independent mapping-ledger registration both reject guard overlap.
- Guard reservations persist through successful mapping and recovery. Release requires stack PTE and lifecycle-ledger absence; retired-root finalization removes the reservation only after the root is empty, RETIRING, and SMP-quiescent. The 28-case guard suite and all five bounded host groups passed at that checkpoint.

## Previous milestone — AP mapping transaction recovery (Milestone 86)

- Added separate recovery entry points for uncertain page mappings, committed-but-unledgered pages, and rollback-required transactions. They share full request/root, generation, extent, storage-disjointness, and capacity validation. Mapping recovery retries only after independent verification proves a pending target slot absent; ledger recovery retries only the pending ledger insertion and never remaps; rollback recovery resumes reverse-order removal of transaction-owned pages.
- Fixed recovery capacity accounting and stack-frame restoration. The 94-case focused mapping suite and all five bounded host groups passed at the Milestone 86 checkpoint. Native assembly/link and firmware boot remained unavailable.

## Previous milestone — transactional AP resource allocation (Milestone 80)

- Added a fixed 96-byte per-AP resource record and a BSP-side transactional allocator for a contiguous 4–64 KiB stack and 1–16 KiB CPU-local extent, using dedicated physical-page owner tags. The allocator receives the AP request and includes the CPU-local virtual start offset when calculating the exact number of backing pages.
- The allocator verifies the global mutation-lock/IF=0 contract, free-list and owner capacity, metadata non-overlap, and generation headroom before claiming pages. If the CPU-local claim fails, it releases the stack claim; rollback failures are preserved as `ROLLBACK_REQUIRED` instead of hiding the outstanding ownership.
- Added a binder that matches the resource record to the AP request, confirms complete owner-ledger coverage, and installs the allocator generation and exact physical bases/sizes into the 128-byte validation context. It invokes the full target-root validator, which checks each virtual page against the matching allocated physical page and restores prior context values on failure.
- `AP_TRAMPOLINE_VALIDATE_CONTEXT` is 128 bytes; the existing 128-byte launch request is unchanged. The resource allocator/binder object is linked into both kernel outputs.
- At this milestone the allocator reserved physical pages only. Later milestones added mapping, recovery, and opt-in initialization; startup remains disconnected from these AP lifecycle calls.

## Previous milestone — UEFI low-memory AP trampoline handoff (Milestone 76)

- The UEFI loader opens the separately packaged `EFI/PROJECT/APTRAMP.BIN`, allocates one `EfiLoaderData` page with `AllocateMaxAddress`, and requires its physical base to be page-aligned in `0x1000..0xFF000` (the complete page remains below 1 MiB).
- The loader accumulates short reads to exactly 4096 bytes, probes one extra byte to reject oversized files, validates the fixed v1 image header and canonical EMPTY mailbox, then publishes the trampoline physical base and size in BootInfo protocol v2.
- The low page is explicitly recorded as a boot-owned memory reservation and excluded from the prospective conventional-memory allocation plan. The kernel rejects malformed or out-of-range trampoline metadata.
- This milestone only loads and reserves the image. It does not prepare the launch mailbox, create an AP stack, map the AP transition environment, write APIC registers, send INIT/SIPI, or bring an AP online. NASM and firmware/emulator execution remain required before relying on the code.
- **Current limit:** Project Assembly remains BSP-only. APIC ICR transport, AP IDT vector handling, permanent per-CPU GDT/TSS/IDT setup, AP admission, TLB shootdowns, and SMP hardware validation remain future work.

## Previous milestone — retired-root finalization gate (Milestone 71)

Added `paging_root_set_finalize_retired` for empty, retired, inactive roots. It requires an empty mapping ledger, zero known detached-table release failures, and exactly zero in all 512 root entries. The root remains registered while its allocator release callback runs; a failed release preserves the root, while success removes its descriptor and marks the address space DESTROYED. Caller-owned metadata is not freed.

## Previous milestone — boot-time page-table root inventory (Milestone 69)

- Added `paging_root_set_init_active`, which records the inherited CR3 root only after validating its live paging snapshot and proving that its table pages belong to a complete, non-overlapping UEFI LoaderData/BootServicesData inventory with WB attributes.
- Startup runs the alias guard's validate-only operation across the complete inherited page-table tree. The root set becomes COMPLETE|SEALED only after the full walk succeeds; only then is the empty MMIO registry initialized. Any failure leaves the root inventory and MMIO registry unavailable.
- Added inactive-root registration and inactive-only removal under the shared page-table mutation lock. Fully built roots are registered before `address_space_build_seal` publishes the build seal; metadata and callbacks must remain stable until successful unregistration.
- Root validation checks `PAGING_INFO` storage intervals, prevents metadata overlap with the root-set header/descriptor array or other records, validates four-/five-level and LA57 agreement, and checks NXE/PCID/WP/global-page metadata against captured control-register state. Initialization is one-shot and refuses nonzero prior state.
- Added `docs/PAGING_ROOT_SET.md` and 29 Python reference/source-contract tests. The root set is still firmware-root-active only: no CR3 switch, ECAM claim/mapping, PCI configuration access, or device MMIO is enabled. The lifecycle lock remains BSP-only; root activation and SMP/AP synchronization are future work. NASM assembly/link and QEMU/OVMF boot remain required validation gates.

## Previous milestone — PCIe ECAM resource authorization (Milestone 66)

- Added `pcie_ecam_authorize_resource`, which orders the full-aperture CPU physical-address/PAT[3]=UC preflight, strict single-descriptor UEFI MMIO ownership proof, alias-guard callback, and exclusive `MMIO_RESOURCE_KIND_ECAM` registry claim.
- The authorization transaction validates fixed-record and dynamic inventory extents, enforces non-overlapping input/output storage, holds the alias guard while installing the registry claim, and releases the guard after both successful and failed claims.
- A successful call returns a generation-protected MMIO registry handle. It does not install a page-table mapping, dereference ECAM, or access PCI configuration space; the handle is ownership bookkeeping, not mapping permission.
- Added `docs/PCIE_ECAM_AUTHORIZATION.md` and 24 Python transaction/source-contract tests. Native NASM assembly/link and QEMU/OVMF boot remain separate required validation gates.

## Previous milestone — exclusive physical-MMIO resource registry (Milestone 65)

- Added a bounded, caller-storage-backed MMIO registry with 64 slots maximum. It provides initialization, exclusive page-aligned physical-range claims, owner/generation-checked release, and a full integrity validator.
- Claims use an atomic compare-exchange spin lock, reject all overlapping intervals (including same-owner duplicates), permit adjacent half-open intervals, and publish monotonically increasing 64-bit generations. Generation wrap is refused.
- Release requires the exact slot/generation/owner token, clears the record and caller token, and rejects replayed or stale handles. The integrity validator checks active counts, zeroed free records, range validity, unique generations, and pairwise non-overlap.
- The registry is linked into both kernel outputs but is not initialized or called by startup. It does not establish MMIO provenance, install mappings, change memory types, or access device registers. ECAM users must first pass the CPU-width, UC-policy, and UEFI-resource-ownership gates and still prevent conflicting page-table aliases.
- Added `docs/MMIO_RESOURCE_REGISTRY.md` and 22 Python reference/source-contract tests. Native NASM assembly/link and QEMU/OVMF boot remain separate required validation gates.

## Previous milestone — PCIe ECAM UEFI MMIO ownership preflight (Milestone 64)

- Added `pcie_ecam_validate_resource_ownership`, a fail-closed cross-check between one MCFG allocation and the complete UEFI physical-memory inventory. It requires a single `EFI_MEMORY_MAPPED_IO` descriptor to contain the entire aperture, requires the descriptor to advertise UC without WB, and rejects all other descriptor overlaps and all four boot-reservation intersections.
- The ownership preflight rejects partial or truncated memory/MCFG inventories and malformed descriptor/reservation metadata. Adjacent descriptors are not merged to claim an aperture.
- This is a firmware memory-map provenance check, not a live resource allocator: it does not inspect PCI host-bridge resource windows, reserve the range, install page tables, verify resulting translations, or access ECAM. It is linked but not called by startup.
- Added 32 reference/source-contract tests for single-owner containment, alias conflicts, partial/split ownership, cache attributes, reservation overlaps, and malformed metadata.

## Previous milestone — PCIe ECAM UC aperture-policy preflight (Milestone 63)

## Kernel and platform foundation

- Added eight host-side source regression tests that lock down early kernel-entry invariants: interrupt/direction state, private stack alignment, BSS clearing, boot-info validation ordering, framebuffer validation, no paging-control or TLB-changing instructions, safe halt loops, and the kernel-ready marker location. See `docs/KERNEL_STARTUP_CONTRACT.md`.

- UEFI x64 application entry point (`boot/uefi/bootloader.asm`).
- Loads `EFI/PROJECT/KERNEL.BIN` from the same FAT filesystem as the bootloader.
- Captures the UEFI memory map, validates a usable GOP framebuffer, and discovers the ACPI 2.0 RSDP when present.
- Validates the kernel image header, entry offset, and complete runtime footprint (including BSS).
- Closes filesystem handles, captures the final memory map, exits UEFI boot services, and transfers control to the kernel.
- Kernel validates the versioned boot information block, records basic CPUID information, clears BSS including its private stack, and draws a basic status screen using the correct RGB/BGR palette.
- Kernel replaces firmware descriptor state with a private GDT, loads a 64-bit TSS, and installs a 256-entry IDT with distinct stubs for all 32 architectural exception vectors. Double fault, NMI, and machine-check exceptions use dedicated IST stacks. Fatal exceptions record vector, error code, RIP, CS, RFLAGS, and CR2, emit a bounded diagnostic message to COM1 when available, then halt. The kernel also emits startup diagnostics through the same optional polling UART.
- Kernel parses the ACPI MCFG table into a bounded PCIe ECAM allocation inventory, validating base alignment, segment/bus windows, reserved fields, range overflow, and overlap. The windows remain unmapped and inaccessible until a verified UC MMIO mapping backend exists.
- Kernel parses MADT topology after validating the ACPI root tables. It records xAPIC/x2APIC processor entries, I/O APIC addresses and GSI bases, interrupt-source overrides, NMI source and processor-local NMI records, and an optional 64-bit Local APIC address override. The parser is bounded and does not initialize or program interrupt controllers.
- Kernel parses selected FADT power metadata read-only, including SCI interrupt, legacy PM block addresses and lengths, HW-reduced ACPI flag, extended PM-timer GAS, and DSDT/FACS pointers. It validates the FADT checksum and referenced DSDT SDT envelope and exposes the bounded AML byte range without interpreting it.
- ACPI root discovery checks RSDP, root-table, and child-table ranges against the preserved UEFI memory map before dereferencing them, including the DSDT referenced by the FADT. ACPI
  tables must fit inside one `EfiACPIReclaimMemory` or `EfiACPIMemoryNVS`
  descriptor. It inventories up to 32 distinct, checksum-valid SSDTs and reports truncation. At startup, a bounded, read-only inventory scans the validated DSDT and SSDTs (1 MiB per table, 4 MiB combined), using PkgLength and NameString parsing plus a recursive-but-limited namespace walker for selected Scope/Device/Processor/PowerResource/ThermalZone containers, Alias, External, and simple scalar Name objects. Per-table outcomes and namespace counts are aggregated. Method bodies remain opaque; unsupported terms stop only that table's scan. This is not a general AML interpreter.
- The kernel builds a bounded physical-memory inventory from every structurally valid UEFI descriptor. It retains up to 512 typed ranges, totals conventional and reserved regions, tracks MMIO/unusable memory and runtime attributes, and records explicit reservations for the kernel image, boot information, UEFI map buffer, and GOP framebuffer. A fail-closed planner subtracts all non-conventional descriptors and page-rounded boot reservations, then sorts and merges up to 1024 usable candidate ranges.
- A bounded physical page allocator initializes a kernel-BSS free-extent table (up to 1024 extents) and a range-granular ownership ledger (up to 256 extents). Claim and owner-checked release routines trim, remove, or split records and coalesce adjacent free extents. Every successful claim/release increments an allocator generation.
- A verified physical-access registry stores up to 256 linear physical-to-virtual windows for allocator-owned pages. M174/M175 startup refreshes it after inactive-root page-table allocations, registering the candidate root, retained smoke data pages, and every still-owned table page only after active-root writable identity aliases and effective-WB policy are re-proved. Each refresh is checked against the allocator generation and expected registry count; failed reconciliation invalidates the registry. The separate opt-in AP resource initializer remains unused by startup. A guarded zero routine revalidates ownership and mapping coverage before writing page contents.
- Startup now installs the boot-continuity identity ranges after the allocator-RAM direct map, registers each range in the inactive root's verified lifecycle ledger, refreshes the page-access registry, and build-seals the candidate root. The root remains inactive and is not activation-ready: the separate transition-readiness gate is not called and no CR3/TLB operation occurs. See `docs/BOOT_CONTINUITY_MAP.md`, `docs/PAGING_SPACE.md`, and `docs/ADDRESS_SPACE_ACTIVATION.md`.
- A read-only paging inspector captures active CR0/CR3/CR4/EFER state and provides a resolver-gated four-/five-level page-table walker for 4 KiB, 2 MiB, and supported 1 GiB pages. A UEFI x64 bootstrap resolver returns identity aliases only for complete table pages contained in eligible firmware descriptors. Startup uses it to verify one kernel-BSS translation. The opt-in AP initializer uses the walker with a caller-provided resolver to prove live writable aliases and effective WB before registration and zeroing. The descriptor WB bit is a capability filter, not proof of the active PTE/PAT/MTRR cache configuration.
- A prospective allocator-RAM direct-map plan now has a read-only PAT/MTRR cache-policy check. Startup snapshots PAT and fixed/variable MTRRs, requires CR0.PG=1 with CR0.CD/NW clear, validates MTRR encodings/overlaps, and marks the plan cache-WB-verified only when every planned range resolves to WB with PAT[0]=WB. The flag does not mean page tables are installed: the direct map remains `PLAN_ONLY`, cannot be dereferenced, and is not registered for physical access. See `docs/CACHE_POLICY.md` and `docs/DIRECT_MAP.md`.
- The direct-map installer now runs during startup after the M173 inactive-root mapping/unmapping smoke. It builds and independently verifies the allocator-RAM map in the exclusive inactive root, with 2-MiB aligned interiors and 4-KiB boundaries; preflight includes allocator owner slots, the bounded table journal, and page-access registry capacity. Startup then rebases and verifies the active-root page-access registry for the inactive root and all still-owned table pages. The direct-map planner remains `PLAN_ONLY`, the root is not activation-ready, and no CR3/TLB operation occurs. See `docs/DIRECT_MAP_INSTALL.md`.
- A read-only 4-KiB page-map preflight validates target ownership through a required policy callback, walks the current hierarchy, records all root-to-leaf indices, identifies missing intermediate levels, computes a proposed leaf PTE, and rejects conflicts, huge-page demotion, and ancestor permission widening. It is only a preflight: no page-table entries are written, no intermediate tables are allocated, and no TLB invalidation is performed. See `docs/PAGING_MAP_PREFLIGHT.md`.
- The address-space lifecycle ledger records independently verified 4-KiB translations in an inactive PCID-0 root. M173 exercises disjoint mapping/unmapping, and M175 registers every boot-continuity identity extent in sorted non-overlapping records after validating each page's owner, translation, supervisor permissions, W^X policy, and cache selector. The ledger verifies PTE absence before dropping a record after an external unmap. It does not itself clear PTEs, reclaim tables, release pages, flush the TLB, or activate CR3; the separate activation gate seals the ledger for its future PCID-0 flush policy. Allocator-RAM direct-map leaves remain outside this generic ledger. See `docs/PAGING_SPACE.md`.
- An opt-in one-page unmap backend clears a verified 4-KiB PTE in an exclusive, never-activated address space, reclaims only empty intermediate tables, and trims/removes/splits the mapping ledger. It retains ownership of the mapped data page, reports detached table-page release leaks, rejects global leaves, and performs no TLB operation because the root has never been loaded. Active or previously activated roots are rejected. See `docs/PAGING_UNMAP.md`.

**Validation status (December 11, 2026):** M175 head `ef8588c4b39fb5bf349741074125947d6edabec9` passed PR run [#48930577909](https://github.com/Aurum15-gif/Project-Assembly/actions/runs/48930577909) and push run [#48930394877](https://github.com/Aurum15-gif/Project-Assembly/actions/runs/48930394877), all 17 native-validation steps, including source/ABI audits, host regression groups, NASM assembly/link, OVMF/QEMU boot with the full inactive address-space build/seal marker, NMI vector 2, machine-check vector 18, double-fault vector 8 via IST1, artifact validation, and final outcome enforcement. M175 was merged to `main` at `c53b4a5bf49bb0b4bef2d50f31b8769cd385866b`.

M161 adds `page_allocator_allocate`, a bounded first-fit allocator for contiguous physical page runs with power-of-two page alignment. It scans the canonical free-range table while the caller holds the global paging mutation lock with IF clear and the SMP reclamation barrier satisfied, then commits ownership through the existing transactional claim path. The caller's output slot is written only after claim succeeds and is checked not to overlap allocator metadata.

The new API is metadata-only: it does not zero or map physical pages, create page tables, or modify CR3/TLB state. It is assembled, linked, and covered by reference/source-contract tests, but normal startup does not call it and no QEMU runtime allocation or candidate-root construction is claimed. The system remains BSP-only; page-access initialization is still empty at boot. The separate QEMU fault tests validate emulated exception delivery, not physical hardware, machine-check recovery, nested NMI policy, or AP-local exception state. Do not deploy to target hardware on CI evidence alone.

This is a minimal boot milestone, not a usable desktop operating system. It has no scheduler, interrupt-controller routing, enabled hardware interrupts, device drivers, filesystem implementation, graphics driver, networking, audio, installer, or application support yet. MADT data is only inventoried; APIC MMIO has not been mapped or initialized. The current TSS/IST setup is limited to the bootstrap processor. Serial diagnostics use legacy COM1 I/O ports and are optional; a missing UART is not treated as a boot failure.

## Build

Build on a host with:

- NASM
- LLVM `lld-link` and `ld.lld`
- Python 3 and Bash

QEMU with x86-64 UEFI firmware is required for virtual boot testing. The original local development workspace lacked NASM, QEMU, and configured OVMF firmware; GitHub Actions now provides the validated native assembly/link and OVMF/QEMU path recorded above.

Run the environment report, full source/reference checks, then build:

```sh
make doctor
make check
make preflight
make build
```

The host-side validation suite is also divided into bounded groups:
`make check-audit` runs source/ABI/build-manifest and syntax audits,
`make check-boot` runs boot, artifact, environment, and harness regressions,
`make check-firmware` runs AML and UEFI inventory reference tests, and
`make check-memory` runs allocator, paging, and address-space reference tests.
`make check` remains the aggregate gate and runs all five bounded groups.

The hosted `.github/workflows/native-validation.yml` workflow records each gate
independently. Host-test and package-bootstrap failures do not suppress the
independent native-build attempt; QEMU runs only when that build succeeds. An
always-run final outcome check keeps the workflow failed if any required gate
failed, after reports and diagnostics have been uploaded. A workflow run is
required before native build or virtual boot can be claimed as verified.

`make doctor` reports native-build and QEMU/OVMF prerequisites without changing
the host. OVMF discovery uses matching CODE/VARS pairs from a single known
firmware variant and directory. Explicit `OVMF_CODE` and `OVMF_VARS` settings
must be supplied together and take precedence; an incomplete explicit pair is
reported as BLOCKED. The pair must also refer to distinct filesystem objects;
hard-link aliases and unverifiable file identity fail closed. `make preflight`
returns a failure status when native-build tools are missing. On Debian/Ubuntu,
use `make bootstrap-toolchain` to print the package-install command without
changing the host. To apply it as root, run
`sudo tools/bootstrap_toolchain.sh --apply`. The bootstrap bounds mirror
acquisition to 15 seconds per protocol by default (set `APT_ACQUIRE_TIMEOUT`
to another positive integer to change it), disables automatic retries, and
checks that every requested package has an install candidate before invoking
`apt-get install`. This catches the case where `apt-get update` exits
successfully despite failed mirror/DNS fetches and no usable package indexes.
A missing candidate stops the bootstrap without installing anything.

The build-manifest audit verifies that every NASM source exists, every
literal `%include` dependency resolves through the configured include paths,
and every produced object is linked exactly once. It does not substitute for a
native assembly/link or boot test.

The build script runs source checks, assembles and links both images, then validates the PE32+ EFI subsystem and kernel image header/footprint. Outputs are created in a private staging directory; the previous `build/` tree remains untouched until post-link verification succeeds. Concurrent native builds are serialized with `.build.lock`, and a failed staging build is discarded. A completed staging tree replaces `build/` only after verification. It creates a UEFI system-partition directory tree under `build/esp`. Copy its contents to the root of a FAT32-formatted UEFI boot device. The bootloader path is `EFI/BOOT/BOOTX64.EFI`; the kernel path is `EFI/PROJECT/KERNEL.BIN`.

The current build script does not format USB drives or write to physical storage.

To launch the build interactively in QEMU, set `OVMF_CODE` and `OVMF_VARS` to
your system's OVMF firmware files, then run `make test`. The interactive runner
uses the shared firmware-pair resolver from `make doctor` and the bounded boot
test, so it cannot mix firmware variants or accept two paths that alias the
same filesystem object. It copies the writable VARS template into a unique
private directory under `build/`, removes that overlay when QEMU exits, and
preserves any pre-existing `build/OVMF_VARS.fd` file. The generated ESP is
used as a virtual FAT drive; the runner does not access physical disks.

For a bounded automated boot check, run `make boot-test`. It captures COM1
output in `build/boot-test.serial.log` and QEMU diagnostics in
`build/boot-test.qemu.stderr.log`. Each run uses a private temporary copy of the
OVMF VARS template, removes the copy after QEMU stops, and leaves both the
original template and pre-existing files in the log directory unchanged. The
check stops after the kernel emits its idle-loop marker or reports a
fatal/startup halt. The default timeout is 60 seconds and can be changed with
`python3 tools/qemu_boot_test.py --timeout SECONDS`. This requires a successful
native build plus QEMU and OVMF. Host-side regression tests use a fake QEMU
process and are included in `make check`; they do not replace an actual virtual
boot.

## Firmware and PCI discovery

Physical-memory classification and explicit reservation overlays are documented in `docs/PHYSICAL_MEMORY_INVENTORY.md`; the fail-closed, page-aligned candidate plan is documented in `docs/USABLE_MEMORY_PLAN.md`; bounded allocator metadata, ownership claims, owner-checked release, free-range coalescing, and allocator generations are documented in `docs/PAGE_ALLOCATOR.md`; the verified physical-to-virtual access registry and guarded zeroing contract are documented in `docs/PAGE_ACCESS.md`. UEFI ACPI range validation is documented in `docs/UEFI_MEMORY_MAP_VALIDATION.md`.
The ACPI summary ABI is documented in `docs/ACPI_DISCOVERY.md`; FADT metadata extraction is documented in `docs/FADT_METADATA.md`; SSDT inventory and AML-range limitations are covered in `docs/ACPI_DISCOVERY.md`; the bounded AML package parser and namespace inventory are documented in `docs/AML_FOUNDATION.md`; MADT CPU and interrupt-controller topology is documented in `docs/MADT_TOPOLOGY.md`, with read-only BSP APIC validation and INIT/SIPI planning in `docs/APIC_DISCOVERY.md`; the PCI inventory ABI and its safety limits are documented in `docs/PCI_ENUMERATION.md`; mapping preflight and address-space lifecycle contracts are documented in `docs/PAGING_MAP_PREFLIGHT.md` and `docs/PAGING_SPACE.md`.
These facilities initially depend on the bootstrap firmware mapping, but startup now builds and seals a complete candidate kernel address space, including the allocator-RAM direct map and boot-continuity identity mappings for kernel sections, boot information, the UEFI memory map, ACPI Reclaim/NVS, and the framebuffer. Every direct-map and boot-map leaf is independently walked; boot-continuity ranges are registered in the verified per-root lifecycle ledger. The page-access registry is refreshed to the final allocator generation before handoff. M179 then switches the BSP to the sealed kernel root after firmware-backed discovery and framebuffer work complete; M180 self-walks the active root through its high-half direct map, and M181 verifies that the former firmware-root identity page and null page are absent. The firmware root remains registered as inactive. Allocator-RAM direct-map leaves are not represented in the generic lifecycle ledger, whose unmap backend remains 4-KiB-only. AP startup, SMP TLB shootdown, general device MMIO, and physical-hardware qualification remain disabled.
Neither firmware module is a replacement for complete ACPI or PCI subsystem
support.

## Boot protocol

The boot information block is defined in `boot/uefi/bootinfo.inc`. Its magic value, version, size, and field offsets are shared by the bootloader and kernel. The kernel obtains its conventional-memory capacity summary from the validated, typed UEFI physical-memory inventory, derives sorted, page-aligned candidate ranges after subtracting reserved/runtime firmware descriptors and boot-owned overlays, and initializes a bounded free-extent allocator and owner ledger. Page-claim and owner-checked page-release APIs update metadata and increment a generation counter. Startup captures active paging state and uses a read-only UEFI identity resolver to validate the translation of one kernel BSS record. The verified access registry initializes empty at boot. The opt-in AP resource initializer can register and zero AP-owned extents only after independently proving active-root writable-WB aliases; startup does not invoke it. The kernel entry convention is `RDI = boot information pointer`. The current exception-frame layout is documented in `docs/X86_64_EXCEPTION_HANDLING.md`. The CPU capability record and interpretation limits are documented in `docs/CPU_CAPABILITY_DISCOVERY.md`.

The `KERNEL.BIN` format is a temporary flat, position-independent bootstrap image. It begins with a 32-byte versioned header containing a magic value, entry offset, and complete in-memory size including BSS; the loader validates these fields before transferring control. Both the file and its runtime footprint must fit within the 4 MiB allocation. The boot information block records the complete in-memory footprint for the physical-memory reservation overlay. The current flat-image model is position-independent: allocated kernel sections permit only PC-relative relocations, with two explicit image-relative absolute fields in the transport header. The diagnostic ELF retains relocation records so the build can audit that contract; see `docs/ELF_RELOCATION_AUDIT.md`.

Native build and VM boot prerequisites and the required validation sequence are tracked in `docs/NATIVE_VALIDATION_STATUS.md`.
A hosted GitHub Actions workflow at `.github/workflows/native-validation.yml` uses the same guarded `tools/bootstrap_toolchain.sh` preflight as local setup, runs all five bounded host groups, builds the EFI/kernel images, and attempts a real QEMU/OVMF boot on push, pull request, or manual dispatch. Its install step includes `make` and `python3`, bounds package acquisition to 30 seconds per protocol, and cannot bypass the package-candidate check with direct `apt-get install` commands. The workflow has not been executed from this local checkout. Before publishing, run `make publish-preflight` for offline branch/worktree/workflow/remote-shape checks. After configuring the intended GitHub `origin`, run `make publish-preflight-remote` to explicitly test bounded, read-only ref access. Then run `make publish-plan` to inspect an exact branch/tag publication plan. The proposed command is atomic and uses empty expected-value leases so a ref created after the read probe cannot be fast-forwarded or replaced. The planner never executes the displayed push command. A successful read probe does not establish write permission.

## Safety

Do not use this build on a computer containing important data without first testing it in a virtual machine and using a separate, disposable USB device. The current code has not been validated on physical hardware. Secure Boot must be disabled for this unsigned custom EFI application.

Kernel entry invariants are documented in `docs/KERNEL_STARTUP_CONTRACT.md`. Boot-continuity mapping policy and activation limitations are documented in `docs/BOOT_CONTINUITY_MAP.md`. Startup installs and verifies the candidate kernel address space, then performs the BSP CR3 handoff at `kernel_idle`; the post-switch self-walk and firmware/null-page absence checks are part of the QEMU boot gate. This remains virtual-machine validation, not physical-hardware qualification.

### Kernel ELF relocation evidence

The native build also links a diagnostic ELF with `--emit-relocs` and audits
its retained x86-64 relocation records. Only PC-relative relocations are
accepted in allocated kernel sections, apart from the two defined image-offset
fields in the 32-byte transport header. This is a build-time safety check; it
does not perform runtime relocation or replace VM/hardware validation.
