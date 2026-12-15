> **Historical archive:** This document contains an older implementation-status snapshot and is not the current project status. For the authoritative current stage, baseline, remaining work, and done-when test, read [ROADMAP.md](../ROADMAP.md). Use [README.md](../README.md) for the current project summary. The technical notes below are retained for historical reference.

# Historical implementation status archive

## Snapshot at M189 — bounded AP INIT transport (December 13, 2026)

M189 adds a bounded INIT assert/deassert transport to the first enabled
non-BSP processor in the validated MADT inventory. The APIC sequence builder
remains read-only; the new sender consumes its prepared command template under
the owner-verified mutation lock with IF clear. xAPIC uses the guarded UC ICR
mapping and x2APIC writes the full destination ID to the ICR MSR. Both paths
have finite delivery-status polling. Two 10-ms INIT delays use bounded PIT
channel-2 polling.

The QEMU startup gate now requires the selected APIC ID in serial output and
checks that the SMP online count remains one. INIT leaves the AP waiting for
SIPI; M189 does not send SIPI, execute the trampoline, install per-AP
descriptors, or admit an AP. Remote TLB shootdown remains unimplemented.

Native self-hosted validation is pending at this checkpoint. Physical-hardware
qualification has not been performed.

## Current validation snapshot — M176 startup activation-readiness gate (December 12, 2026)

The validated development line is
`work/m176-activation-readiness-startup-gate`, at commit
`c96886836922f4a317d43e54ca0eb538d0ee32ec`. GitHub Actions run #1096
([run ID 48997775468](https://github.com/Aurum15-gif/Project-Assembly/actions/runs/48997775468))
passed the complete required workflow: source/ABI/build-manifest audits,
boot/artifact regressions, transactional-build checks, firmware inventory
tests, allocator/paging/address-space reference tests, native NASM assembly/link,
OVMF/QEMU boot, NMI/vector-2, machine-check/vector-18, double-fault/vector-8
through IST1, artifact upload, and final required-outcome enforcement.

After the M175 candidate-root build and build seal, BSP startup now calls
`address_space_build_prepare_activation`. It validates the report independently,
including exact readiness flags, zero error, candidate-root identity, address
space/allocator/activation generations, and PCID-0 flush requirement. The gate
seals `PAGING_SPACE_INFO` metadata and marks the software preconditions ready.
Failures are fail-closed and retain report plus stage diagnostics.

The M176 debug cycle corrected three concrete issues: inherited FS/GS selectors
are cleared after the private GDT is installed; code/data GDT descriptors
pre-set the CPU-managed accessed bit; and the transition range verifier reloads
`PAGING_RESULT.effective_flags` after the leaf-size check before applying
permission predicates. Regression tests cover each invariant.

The candidate root remains inactive and is not loaded into CR3. No paging-root
switch or TLB invalidation is performed; PCID 0 requires a flushing CR3 load
before a future activation attempt. Physical-hardware qualification, AP startup,
SMP transition, and the actual CR3/TLB activation protocol remain outstanding.

M175 is merged to `main` at commit
`c53b4a5bf49bb0b4bef2d50f31b8769cd385866b`. PR workflow run
[#48930577909](https://github.com/Aurum15-gif/Project-Assembly/actions/runs/48930577909)
and push workflow run
[#48930394877](https://github.com/Aurum15-gif/Project-Assembly/actions/runs/48930394877)
passed all 17 required steps on head
`ef8588c4b39fb5bf349741074125947d6edabec9`: source/ABI/build-manifest
audits, all host regression groups, allocator/paging/address-space tests,
NASM assembly/link, OVMF/QEMU boot with the full build/seal marker, NMI,
machine-check, double-fault/IST1, artifact upload, and final outcome
enforcement.

Startup calls `address_space_build_inactive` after the M173 inactive-root
mapping/unmapping smoke. The builder installs the M174 allocator-RAM direct
map first, then installs boot-continuity identity mappings in the same private
inactive root: page-separated kernel header/text/rodata/data-BSS, boot-info,
the retained UEFI memory-map buffer, ACPI Reclaim/NVS, and the GOP framebuffer.
The boot-map installer preserves the planned W^X and cache policy (WB/PAT0 for
normal RAM, verified UC/PAT3 for the framebuffer) and independently re-walks
every 4-KiB translation, supervisor permissions, selector bits, and Global=0.

A composite lifecycle owner validator checks M173 allocator pages against the
allocator ledger and boot-continuity pages against the immutable boot-map plan,
including the original full cache-selector flags. Each boot-continuity extent
is registered in the sorted per-root ledger; large extents are split at the
mapping API's maximum per-record page count. Preflight includes the shared
table-allocation journal and final page-access registry capacity before the
boot-map installation stage.

After every build attempt, startup refreshes the active-root page-access
registry for the inactive root, the four retained M173 smoke data pages, and
all still-owned page-table pages. The registry count and allocator generation
are verified. The builder's seal checks installer accounting and re-walks all
boot-continuity mappings before recording `ADDRESS_SPACE_BUILD_FLAG_SEALED`.
The existing global root-inventory descriptor retains its original
lock-independent table-owner callback; the stricter lock-owned callback is
used only inside commit backends.

The candidate root is populated and build-sealed but remains inactive and is
not activation-ready. The allocator-RAM direct-map leaf extents are not
represented in the per-root lifecycle ledger, and the separate
`address_space_build_prepare_activation` transition-readiness gate is not
called. No CR3 switch, TLB invalidation, AP startup, or physical-hardware
activation is performed. Physical-hardware qualification and the future
activation backend remain outstanding.

## Previous validation snapshot — M174 allocator-RAM direct map (December 11, 2026)

M174 is merged to `main` at commit
`4354886e976cd8b840749ed6ae3f01c9ec244045`. PR workflow run
[#48921362494](https://github.com/Aurum15-gif/Project-Assembly/actions/runs/48921362494)
and push workflow run
[#48921359646](https://github.com/Aurum15-gif/Project-Assembly/actions/runs/48921359646)
passed all required gates on head
`3da839c81ba12787bbabd64421a1c251bbe034c9`: source/ABI/build-manifest
audits, all host regression groups, allocator/paging/address-space reference
tests, NASM assembly/link, OVMF/QEMU boot with the inactive direct-map and
page-access-registry marker, NMI, machine-check, double-fault/IST1, artifact
upload, and final outcome enforcement.

M174 calls `direct_map_install` during startup after the M173 inactive-root
mapping/unmapping smoke. The installer builds the allocator-RAM direct map only
in the private inactive root, using 2-MiB aligned interiors and 4-KiB extent
boundaries. Every leaf is independently verified for exact translation,
supervisor writable/NX permissions, PAT index zero, and Global=0. Preflight
checks free pages, owner slots, the table-allocation journal, and the final
page-access registry capacity before any leaf is committed.

A dedicated allocator-ledger callback validates newly allocated table pages
while the global paging mutation lock is held; the page-access-backed validator
remains in use for root inventory and address-space lifecycle checks. The
active-root writable identity alias and effective-WB policy are independently
re-proved before each table page is touched. After every installer attempt,
startup rebases the active-root page-access registry to the current allocator
generation and re-registers the inactive root, the four retained M173 data
pages, and every still-owned table page. Registry count and generation are
checked; failed reconciliation invalidates the registry and marks the
installer failed.

The direct-map planner remains `PLAN_ONLY`, and the built target root remains
inactive and not activation-ready: its direct-map leaves are not in the
per-root mapping ledger or active-root page-access registry. No CR3 switch,
TLB invalidation, AP startup, or physical-hardware execution is performed.
Future complete kernel/boot mapping registration, alias-guard scan, build/seal,
and activation remain separate work.



## Previous validation snapshot — M161 bounded physical page allocation (December 11, 2026)

The current validated development line is
`work/m161-bounded-physical-page-allocation`. GitHub Actions run
[#563](https://github.com/Aurum15-gif/Project-Assembly/actions/runs/48898102540)
passed all 18 workflow steps at implementation commit
`828d3350339a14d8c9505cdcf2f4bd3d7db0d41d`. This includes source/ABI/build
audits, all five bounded host groups, native NASM assembly/link, ordinary
OVMF/QEMU boot, separate NMI vector-2/IST2 and synthetic MCE vector-18/IST3
delivery, generated double-fault vector-8/IST1 delivery, artifact upload, and
the final required-outcome gate.

M161 adds `page_allocator_allocate`: bounded first-fit selection of one
contiguous free extent satisfying a requested page count and power-of-two
page alignment. The caller must own the global paging mutation lock with IF
clear and the SMP reclamation barrier satisfied. The API scans and validates
free-range bounds/accounting, then calls the transactional
`page_allocator_claim`; it writes the output physical base only after the
ownership commit. The output slot must not alias the allocator info, free-range
array, or owner array. Allocation changes metadata/generation only.

The routine is assembled and linked and its reference/source-contract tests
pass CI, but normal startup does not call `page_allocator_allocate`. The QEMU
boot and fault tests do not perform a runtime page allocation or construct an
inactive candidate root. No physical page is zeroed or mapped by this API, and
no CR3/TLB operation is introduced. Physical hardware, live page initialization,
candidate-root construction, and the future activation backend remain
unqualified.


## Previous validation snapshot — M160 fatal exception-path activation gate (December 11, 2026)

The current validated development line is
`work/m160-activation-fatal-path-verifier`. GitHub Actions run
[#539](https://github.com/Aurum15-gif/Project-Assembly/actions/runs/48895441477)
passed all 18 workflow steps at commit
`b9662547886c37d844527e1c48a92c29d0baeb57`. This includes source/ABI/build
audits, all five bounded host groups, native NASM assembly/link, ordinary
OVMF/QEMU boot, separate NMI vector-2/IST2 and synthetic MCE vector-18/IST3
delivery, generated double-fault vector-8/IST1 delivery, report/artifact
upload, and the final required-outcome gate.

M159 integrated a fresh BSP transition-state capture and the generation-sealed
transition-precondition verifier into `address_space_build_prepare_activation`.
M160 changes the aggregate verifier to call
`address_space_build_verify_fault_path`, which composes the descriptor/IST/CPU
audit with candidate-root permissions/cache checks for exception entry,
dispatcher, serial writer, fatal and vector-specific messages, diagnostic
slots, and serial-ready state. This makes the fatal exception dependency chain
part of the optional activation-readiness proof.

The activation-readiness function is still not called by normal startup. CI
proves assembly/link and source/ABI behavior, not execution against a live
candidate root. No CR3 write, page-table mutation, TLB invalidation, or
candidate-root activation has occurred. Physical hardware, AP-local exception
state, and a future flushing CR3 activation backend remain unqualified.


## Previous validation snapshot — M159 activation transition-precondition gate (December 11, 2026)

The current validated development line is
`work/m159-activation-transition-precondition-gate`. GitHub Actions run
[#510, attempt 2](https://github.com/Aurum15-gif/Project-Assembly/actions/runs/48894077805)
passed all 18 workflow steps at branch-head commit
`71b0032fec98e42c1a98722b29c618764165adc9`. This includes source/ABI/build
audits, all five bounded host groups, native NASM assembly/link, ordinary
OVMF/QEMU boot, separate QEMU NMI vector-2/IST2 and synthetic MCE
vector-18/IST3 delivery, and generated double-fault vector-8/IST1 delivery.
The final required-outcome gate succeeded.

M159 integrates `address_space_build_verify_transition_preconditions` into
`address_space_build_prepare_activation`. The routine captures a fresh
144-byte `BSP_TRANSITION_STATE` in its aligned local stack frame and runs the
generation-sealed descriptor/range/cache/registry/allocator audit immediately
before `paging_space_seal_for_activation`. Capture and verifier failures clear
READY and are recorded in the activation report. The existing boot-mapping
rewalk, allocator/installer checks, and paging-space seal remain in place.

The activation-readiness routine remains opt-in: kernel startup does not call
it, and the ordinary QEMU boot does not execute the new candidate-root gate.
This CI run proves assembly/link and source/ABI behavior, not execution of
`address_space_build_prepare_activation` against a live candidate root. No
CR3 write, page-table mutation, TLB invalidation, or candidate-root activation
has occurred. Physical hardware, AP-local descriptor/exception state, and a
future flushing CR3 activation backend remain unqualified.


## Previous validation snapshot — M157 double-fault delivery (December 11, 2026)

The current validated development line is
`work/m157-qemu-double-fault-delivery-test`. GitHub Actions run
[#466](https://github.com/Aurum15-gif/Project-Assembly/actions/runs/48891952856)
passed all 18 workflow steps at branch-head commit
`ed5a3a84e5f1aa9267f72854f36fbfed77ac5c65`. This includes host/source/ABI
audits, native NASM assembly/link, ordinary OVMF/QEMU boot, and isolated QEMU
fault-delivery runs for NMI vector 2 / IST2, synthetic machine check vector 18 /
IST3, and a generated double fault vector 8 / IST1. The final double-fault gate
observed the vector-8 diagnostic followed by the common fatal marker and
confirmed that QEMU remained active in the fatal HLT loop.

The double-fault harness uses a disposable single-vCPU QEMU instance with
private QMP/GDB Unix sockets and a private OVMF variable-store copy. It arms a
one-shot NMI return only in the test VM to wake the BSP from HLT; the dispatcher
clears the flag before IRETQ. The test-only trigger then sets non-canonical RSP
immediately before PUSH, causing #SS delivery to escalate to #DF/IST1. With the
flag unset, ordinary NMI delivery continues through the fatal path.

These CI results validate emulated boot and exception delivery only. They do
not qualify physical hardware, machine-check recovery, NMI nesting, external
interrupt routing, AP-local descriptor setup, or CR3 activation. The candidate
root and generation-sealed transition verifiers remain opt-in and are not
called by normal startup or the exception smoke tests. Older milestone entries
below retain their original validation-environment status as historical
records; this current snapshot supersedes them for the branch head above.


## Current tooling milestone — interactive QEMU firmware safety (Milestone 95)

The interactive `tools/run_qemu.sh` runner now calls the shared
`tools/ovmf_firmware.py` resolver rather than finding CODE and VARS
independently. Automatic discovery therefore selects one complete firmware
variant; explicit configuration must provide both paths; symlink and hard-link
aliases, empty/unreadable files, and unverifiable file identity fail closed.
The shell runner creates a unique writable VARS overlay beneath `build/` and
removes it on normal QEMU exit or a handled signal. It no longer writes the
fixed `build/OVMF_VARS.fd` path and now requires both EFI loader and kernel
artifacts before launch. Five shell-level fake-QEMU tests cover pathnames with
spaces, overlay contents and cleanup, nonzero QEMU exit and termination signal, hard-link rejection,
partial explicit configuration, and preservation of an existing legacy-path
file. These are host-side tests only; no actual QEMU boot is claimed.

## Previous tooling milestone — OVMF firmware file-identity preflight (Milestone 94)

The shared OVMF resolver and direct QEMU boot-test API now verify that CODE and VARS paths identify distinct filesystem objects. This supplements resolved-path comparison to catch hard-link aliases; identity-check errors fail closed. Automatic discovery skips aliased pairs, and explicit/direct callers are rejected before QEMU starts. Focused regressions cover hard-link aliases and an identity-check failure. This is host-side preflight validation only.

## Previous tooling milestone — isolated QEMU firmware-variable overlays (Milestone 93)

The bounded QEMU boot-test harness now creates a unique writable OVMF VARS
copy under a per-run temporary directory. The copy and directory are removed
when the fake or real QEMU process stops, including fatal, timeout, and early
exit outcomes. The source VARS template and any existing file using the old
fixed overlay name remain untouched. Host-side regression coverage verifies
the copy contents, source preservation, collision preservation, and cleanup.
This tooling change does not constitute native assembly, kernel linking, or
firmware boot validation. NASM, QEMU, and OVMF remain unavailable in the
current execution environment.

## Current AP lifecycle implementation — concrete resource lifecycle dispatcher (Milestone 90)

**Source implementation:** Added the fixed 112-byte `AP_TRAMPOLINE_RESOURCE_LIFECYCLE_ADAPTER` and exported `ap_trampoline_resources_lifecycle_dispatch`. The callback context cookie and callback code address must match this exact adapter. Preflight validates all adapter object pointers and alignments, journal/request/resource/map identities, the target address-space pair, launch generation, APIC topology snapshot, nested unmap/teardown/finalizer context identities, root-set identity, and disjointness between the adapter and every referenced control block. The launch-state validator is an explicit caller-supplied function/cookie and must prove the AP never used the target root before any teardown operation.

The dispatcher maps coordinator phases onto the existing allocation, mapping/recovery, binding, initialization, root retirement, page unmap, bounded root teardown, and allocator-release APIs. Mapping recovery routes EMPTY/PREPARED to initial map, MAPPING_RECOVERY to exact mapping recovery, COMMITTED_UNLEDGERED/LEDGER_PARTIAL to ledger-only recovery, and ROLLBACK_REQUIRED to reverse-order rollback recovery. A fully LEDGERED transaction is accepted only after every stack and CPU-local page is independently confirmed by both its exact one-page AP-owned ledger row and the adapter's `verify_page` callback. Teardown checks exact PTE/ledger agreement before unmapping, drains additional ledger-backed 4-KiB mappings through `paging_space_teardown_step`, verifies the target space is DESTROYED and the root descriptor is absent, then releases CPU-local pages and stack pages in reverse allocation order.

Added read-only `page_access_free_contains`, which proves a whole extent lies in one coalesced free row with no owner overlap while validating free/owner ledger structure and page totals. The dispatcher treats a release as ALREADY only when the entire extent is proven free; a retry is allowed only when the exact owner record still covers the extent. Partial or contradictory allocator state is fatal. Root teardown does not split huge pages or remove untracked residual leaves; those remain a hard finalization barrier and AP physical pages stay owned. Caller-supplied launch proof and stable control metadata remain trust/lifetime boundaries.

**Focused validation:** dispatcher source-contract suite: 16 PASS; page-access free-range reference checks pass; ABI audit tests: 6 PASS; AP mapping: 94 PASS; AP resources: 20 PASS; AP initialization: 16 PASS; guard reservations: 28 PASS; lifecycle reference model: 25 PASS; local-label checker: 4 PASS.

**Host validation:** all five bounded groups passed independently on the final source: `make check-audit`, `make check-boot`, `make check-build-transaction`, `make check-firmware`, and `make check-memory`. The audit checked 39 NASM source/object pairs, one standalone flat image, three linker invocations, 129 exported symbols, 107 call-entry stack checks, and local-label scope across 40 assembly sources. The aggregate `make check` was not run as one command.

**Native/integration boundary:** source and reference tests do not execute NASM machine code. `make doctor` reports NASM, QEMU, OVMF_CODE, and OVMF_VARS missing; `make native-build` stops safely at prerequisite preflight. No native assembly, kernel link, QEMU/OVMF boot, or hardware validation is claimed. The dispatcher is not called by startup. AP startup, INIT/SIPI, CR3 activation, TLB invalidation, live-AP hot removal, and multicore execution remain disabled.

## Previous milestone — AP resource lifecycle coordinator (Milestone 89)

**Source implementation:** Added the fixed 128-byte `AP_TRAMPOLINE_RESOURCE_LIFECYCLE` journal and 24-byte callback context, with three exported entry points: `ap_trampoline_resources_lifecycle_begin`, `ap_trampoline_resources_lifecycle_begin_teardown`, and `ap_trampoline_resources_lifecycle_step`. Creation is sequenced through allocation, mapping, binding, active-root alias verification/zero initialization, and READY. Preflight derives stack/local page counts from resource byte sizes and request virtual addresses, checks canonical bounds and root identity, requires an inactive/unsealed/never-activated PCID-0 target, and requires the resource record and mapping transaction to be fresh and disjoint from all coordinator objects.

The MAP phase admits only EMPTY, PREPARED, mapping, mapping-recovery, committed-but-unledgered, partial-ledger, or fully LEDGERED journals. It checks mapped/ledgered counter bounds and pending-kind validity. `ROLLBACK_REQUIRED` is rejected from normal creation progress and must be reconciled independently. BIND and later phases require the exact target-space/resource identity, a complete mapped and ledgered count for both extents, and a completely cleared pending tuple. After successful MAP, all later callbacks must preserve that complete mapping-transaction state. The callback may not mutate any coordinator journal field or callback-context field; the coordinator snapshots and rechecks them around each call.

Teardown may begin only from READY with the complete creation bitmap, a valid resource record, a fully LEDGERED mapping transaction, and the AP launch manager's proof that this AP was never launched on the target root. The `AP_QUIESCED` bit is only a caller assertion; the `RETIRE_ROOT` callback must consult the authoritative launch record, and root retirement independently rejects activated/sealed roots. Live-AP hot removal is not supported. Teardown retires the root, unmaps CPU-local then stack pages in descending index order, finalizes the empty root after SMP quiescence (which also releases its stack guard registration), and returns CPU-local then stack extents to the allocator. Physical release is impossible before the target space is marked DESTROYED with an empty mapping ledger. PTE/ledger disagreement is a fatal ownership inconsistency, not an automatic repair.

The callback outcomes are DONE, ALREADY, RETRY, UNCERTAIN, and FATAL. RETRY/UNCERTAIN preserve the exact operation, cursor, and generation. ALREADY requires independent proof that the operation's exact postcondition already holds; allocator release cannot be treated as idempotent without checking the complete owner/free ledgers. A 32-generation headroom check bounds the remaining lifecycle steps. Existing resource, request, map transaction, adapter, and guard ABIs remain unchanged; resource state RELEASED is additive.

**Integration limitation:** this milestone provides the runtime coordinator and its explicit callback contract, not a default concrete dispatcher. The opaque callback cookie must point to a stable caller-owned bundle containing the mapping, validation, initialization, unmap, retirement/finalization, allocator, and authoritative AP launch-state contexts. Each adapter must enforce the underlying API's IF/lock/ownership requirements and verify postconditions. The coordinator is not called by startup. AP startup, INIT/SIPI delivery, CR3 activation, TLB invalidation, AP-side execution, and multicore operation remain disabled.

**Focused validation:** `tools/test_ap_resource_lifecycle.py`: 25 PASS; AP mapping: 94 PASS; AP resource allocation: 20 PASS; AP initializer: 16 PASS; guard reservations: 28 PASS; local-label checker: 4 PASS. Lifecycle coverage includes complete create/teardown, reverse-order page cursors, partial mapping retries, uncertain-side-effect reconciliation, immutable journal/context, exact completion masks, guard lifetime through root finalization, PTE/ledger disagreement, and release-before-root-finalization rejection. The reference model and source-contract tests do not execute NASM machine code.

**Host validation:** all five bounded groups passed independently on this source tree: `make check-audit`, `make check-boot`, `make check-build-transaction`, `make check-firmware`, and `make check-memory`. The audit checked 39 NASM source/object pairs, one separately packaged flat image, three linker invocations, 127 exported symbols, 102 call-entry stack checks, and local-label references across 40 assembly source files. The aggregate `make check` was not run as one command.

**Native build boundary:** `make doctor` reports NASM, QEMU, OVMF_CODE, and OVMF_VARS missing. `make native-build` stopped safely at prerequisite preflight (exit 2). No NASM assembly, native kernel link, emitted relocation inspection, firmware boot, or hardware validation is claimed. AP startup, INIT/SIPI delivery, CR3 activation, TLB invalidation, AP-side execution, and multicore operation remain disabled.

## Current milestone — AP stack guard-page reservations (Milestone 88)

**Source implementation:** Added a root-scoped guard reservation registry with the fixed 56-byte `PAGING_GUARD_RESERVATION` request and 64-byte internal rows. Each AP stack reserves one unmapped 4-KiB virtual page immediately below its stack extent, keyed by target root, APIC ID, launch generation, extent, and canonical-address width. New reservations require an inactive, unsealed root, IF=0, a valid ledger, and proof that both the guard PTE and every stack PTE are absent. Exact re-registration is permitted only for the same launch identity during mapping/ledger/rollback recovery. The generic 4-KiB/2-MiB map planner rejects ranges overlapping a guard; `paging_space_register_verified` independently rejects overlapping ledger publication. Reservations persist after successful mapping and through recovery. Rollback unmaps CPU-local then stack pages in reverse order and releases the guard only after all stack PTEs are absent. Guard-release failure remains retryable even with zero mapping rows. Retired-root finalization forgets that root's guard rows only after the root is empty, RETIRING, and SMP-quiescent.

**Focused validation:** `tools/test_paging_guard.py`: 28 PASS; AP mapping suite: 94 PASS; AP resource allocation: 20 PASS; AP initializer: 16 PASS; local-label scope tests: 4 PASS. The guard suite covers 48-/57-bit canonicality, overflow, per-root policy, idempotent recovery, conflicts, 4-KiB/2-MiB planner rejection, ledger rejection, registry corruption, safe release, rollback retry, and root retirement.

**Host validation:** all five bounded project groups passed independently on the final source tree: `make check-audit`, `make check-boot`, `make check-build-transaction`, `make check-firmware`, and `make check-memory`. The audit checks 39 NASM source/object pairs, one separately packaged flat image, three linker invocations, 124 exported symbols, 99 call-entry stack checks, and local-label references across 40 assembly source files. The aggregate `make check` was not run as one command.

**Activation/native boundary:** guard reservations are opt-in through the AP mapping transaction; startup does not allocate/map AP resources, activate a target root, send INIT/SIPI, change CR3, or invalidate TLBs. `make doctor` reports NASM, QEMU, OVMF_CODE, and OVMF_VARS missing. `make native-build` stopped safely at prerequisite preflight. No native assembly, link, firmware boot, or hardware validation is claimed.

## Previous milestone — AP resource alias verification and initialization (Milestone 87)

**Source implementation:** Added the opt-in `ap_trampoline_resources_initialize` operation. Its 88-byte context carries the active paging snapshot destination, CPU state, cache-policy snapshot, 40-byte page-access registry, resolver, verified active-root candidate aliases, and BSP stack bounds. It accepts only a READY resource and fully LEDGERED transaction for an inactive target root. Under IF=0 and BSP ownership of the global mutation lock, it verifies every page of both active-root aliases as exact-PA, present, writable, supervisor-only, NX, PAT index zero, and effectively WB. It preflights both complete extents and registry capacity before publication, then registers exact aliases and zeroes all allocator-owned pages. The access registry supports 48-/57-bit canonical width and rejects conflicting virtual or physical aliases.

**Focused validation:** initializer source/reference suite: 15 PASS. The initializer is opt-in and is not connected to startup. It does not activate the target root, write CR3, invalidate TLBs, send INIT/SIPI, or admit APs. Native assembly/link, firmware boot, and hardware validation remain outstanding.

## Previous milestone — AP mapping recovery (Milestone 86)

**Source implementation:** Added `ap_trampoline_resources_map_recover`, `ap_trampoline_resources_ledger_recover`, and `ap_trampoline_resources_map_rollback_recover`. Each entry point shares the mapper's complete request/root, inactive-root, ledger, generation, extent, storage-disjointness, and capacity preflight. Mapping recovery independently verifies the durable pending translation and retries `map_page` only when verification proves the target slot absent; any retry commit is verified again before ledger publication. A definite retry failure after verified absence rolls back earlier owned pages, while conflict/uncertainty retains pending evidence. Ledger recovery verifies and retries only the pending one-page registration and never remaps it. Both recovery paths resume the normal stack-then-local loop from mapped/ledgered counters. Rollback recovery accepts only a `ROLLBACK_REQUIRED` journal with no pending page and equal mapped/ledgered counters, then retries reverse-order unmapping. The ordinary map entry remains restricted to EMPTY/PREPARED states; the shared mapper restored its then-current 200-byte local frame on every stacked return; Milestone 88 later extends this frame for the guard request. The 96-byte resource record, 128-byte request/validation ABIs, 136-byte transaction journal, and 40-byte adapter context remain unchanged.

**Host validation:** the AP mapping reference/source-contract suite passes 94 tests; the AP resource allocation suite remains at 20 tests. Milestone 86 focused tests cover capacity-limit preservation across recovery counter math, exact stack-frame restoration, recovery entry routing, exact pending-page/extent binding, map retry only after absent verification, ledger retry without remapping, and rollback using only ledger-owned pages. All five bounded host groups pass independently: `make check-audit`, `make check-boot`, `make check-build-transaction`, `make check-firmware`, and `make check-memory`. The audit checks 39 NASM source/object pairs, one separately packaged flat image, three linker invocations, 118 exported symbols, and 93 call-entry stack frames. The aggregate `make check` was not run as one command.

**Validation boundary:** these Python tests do not assemble or execute NASM machine code. NASM, QEMU, and OVMF are unavailable, so native assembly/link and firmware boot are not claimed. AP startup, INIT/SIPI delivery, CR3 activation, TLB invalidation, and multicore execution remain disabled.

## Previous milestone — transactional AP resource allocation (Milestone 80)

**Source implementation:** added the fixed 96-byte `AP_TRAMPOLINE_RESOURCE_RECORD` ABI and `kernel/cpu/ap_trampoline_resources.asm`. `ap_trampoline_resources_allocate(RDI=record, RSI=request)` requires IF=0, BSP ownership of the shared mutation lock, and no pending SMP reclamation barrier. It validates the request launch generation, reserved fields, flags, and CPU-local canonical address before claiming anything. It derives the CPU-local claim page count from the request virtual-address page offset plus the requested byte length, preventing under-allocation for page-crossing objects. It validates pairwise disjoint allocator/record metadata, free-list counters, owner capacity, and generation headroom, then first-fit claims a contiguous 4–64 KiB stack under `PAGE_OWNER_AP_STACK` and a contiguous 1–16 KiB CPU-local extent under `PAGE_OWNER_AP_CPU_LOCAL`. Both claims must complete with the exact expected allocator generation before the record becomes READY. A failed second claim rolls the stack claim back; allocator API failures are distinguished from genuine no-space results. A failed rollback or malformed post-claim snapshot preserves the remaining owned extents in `ROLLBACK_REQUIRED` for explicit reconciliation.

`ap_trampoline_resources_bind` binds a READY resource record to the matching request and 128-byte validation context. It checks launch/APIC identity, owner-ledger coverage of both complete physical extents, allocator generation stability, and pairwise disjointness of the record, request, context, sequence, APIC inventory, allocator header, and allocator metadata arrays. It transactionally installs the allocator pointer/generation, exact requested byte sizes, and allocated physical bases into the validation context, then calls `ap_trampoline_validate_root`. That root callback verifies every virtual page translates to the exact allocated physical page with the existing permissions, effective WB, and owner requirements. Any failed proof restores the original context values.

**ABI:** `AP_TRAMPOLINE_VALIDATE_CONTEXT` is now 128 bytes. The 128-byte `AP_TRAMPOLINE_REQUEST` remains unchanged. The new `AP_TRAMPOLINE_RESOURCE_RECORD` is 96 bytes. The resource module is linked into both kernel outputs and its 20-test reference/source-contract suite is integrated into `check-memory`.

**Host validation:** all five bounded project groups passed independently: `check-audit`, `check-boot`, `check-build-transaction` (8 tests), `check-firmware`, and `check-memory`. The focused resource suite passes 20 tests; the AP validation suite passes 58 tests and the AP trampoline preparation suite passes 73 tests. The audit checks 39 NASM source/object pairs, one standalone AP image, three linker invocations, 114 exported symbols, and 91 call-entry stack checks. These Python tests are reference/source-contract tests; they do not execute NASM machine code. The aggregate `make check` was not run as one command.

**Milestone 80 activation boundary:** allocation and binding were opt-in only; the allocator reserved but did not map or zero pages. Milestone 85 subsequently adds the explicit map-before-bind adapter sequence described above. There is still no `READY`-resource release routine until a safe page-table unmap/teardown transaction exists. No startup call, INIT/SIPI delivery, APIC ICR write, CR3 activation, TLB invalidation, or AP admission is connected.

**Native validation:** NASM, QEMU, and OVMF are unavailable in the current environment. Native assembly/link and firmware boot remain outstanding.

## Previous milestone — AP executable-resource and per-AP cache validation (Milestone 79)

**Source implementation:** expanded `AP_TRAMPOLINE_VALIDATE_CONTEXT` from 96 to 112 bytes while preserving the 128-byte request ABI. The context now carries the complete executable-entry code base and size. `ap_trampoline_validate_root` requires the entry to lie inside that bounded code extent, validates every intersecting 4-KiB mapping as supervisor RO/X/WB, and requires each physical page to be owned by `PAGE_OWNER_KERNEL`. Code may not overlap the AP stack or CPU-local object.

Added the 56-byte `AP_TRAMPOLINE_LOCAL_CACHE_CONTEXT` and exported `ap_trampoline_validate_local_cache`. On the executing AP, the new gate captures that processor's `CPU_INFO`, active `PAGING_INFO`, PAT, and MTRR state; checks the active root and physical/virtual widths; then re-runs the full page/root/extent ownership proof using AP-local cache-policy data. It validates pairwise non-overlap and non-wrapping of all scratch regions against the request, base context, APIC_INFO, memory-map and allocator arrays, and BSP snapshots. Before and after the proof it uses the new read-only `paging_global_lock_is_held_by` API to verify that IF=0 and the lock owner sidecar still names the BSP APIC ID from the request.

**Focused tests:** 58 AP trampoline reference/source-contract tests pass; the SMP coordination suite has 69 tests, including the cross-CPU lock query. Coverage includes code extent bounds, entry containment, interior-page permissions, kernel ownership, writable-data overlap, AP feature-state requirements, active-root/width mismatch, PAT/MTRR rejection, per-AP effective-WB failures, plus alignment and capacity checks for every source metadata array used by the AP-local gate.

**Host validation:** all five bounded project groups passed independently: `check-audit`, `check-boot`, `check-build-transaction` (8 tests), `check-firmware`, and `check-memory`. The audit checks 38 NASM source/object pairs plus one separately packaged flat image, three linker invocations, 111 exported symbols, and 89 call-entry stack checks. The aggregate `make check` was not run as one command.

**Activation boundary:** all validators remain opt-in. No AP resource allocator is connected to startup, and `ap_trampoline_validate_local_cache` is not yet installed as the AP entry gate. No INIT/SIPI delivery, APIC ICR writes, CR3 activation, TLB invalidation, or AP online admission is connected.

**Native NASM assembly/link:** blocked at prerequisite preflight; NASM is unavailable. `make doctor` reports `nasm`, `qemu-system-x86_64`, `OVMF_CODE`, and `OVMF_VARS` missing; LLD and Python are present.
**QEMU/OVMF boot:** not performed; QEMU and OVMF are unavailable.

### Implemented

1. Validate the complete supervisor RO/executable/WB code extent and require kernel-owner ledger coverage for every backing page.
2. Preserve full stack and CPU-local extent checks with dedicated allocator tags.
3. Capture and validate the executing AP's own CPU features, active root, PAT, and MTRRs before rechecking every resource page's effective WB policy.
4. Reject scratch-pointer overlap with the major source snapshots and backing metadata arrays; retain generation-bound allocator/page-table proof.
5. Add reference/source-contract tests for the new code and AP-local cache gate; align and bound every backing metadata array, include APIC_INFO in the disjointness inventory, and verify the BSP's owner sidecar before and after the cross-CPU proof.

### Validation and safety boundary

The Python suite is a reference model and source-contract test; it does not execute NASM machine code. The AP-side gate is callable but is not wired into the trampoline startup or AP admission path. A future caller must provide valid disjoint scratch buffers and keep the shared mutation lock held across the local AP proof. Native assembly, real firmware boot, and hardware validation remain outstanding. No USB device or target SSD was accessed or modified. Project Assembly remains an early OS bootstrap, not an installable desktop OS.

## Previous milestone — UEFI low-memory AP trampoline handoff (Milestone 76)

**Source implementation:** the UEFI loader now opens `EFI/PROJECT/APTRAMP.BIN`, allocates one `EfiLoaderData` page with `AllocateMaxAddress`, requires a 4-KiB-aligned base in `0x1000..0xFF000`, accumulates short reads to exactly 4096 bytes, probes EOF with a one-byte read, and validates the immutable header plus canonical EMPTY mailbox. BootInfo protocol v2 carries the physical base and image size; the kernel validates those fields, and the memory inventory adds a fifth explicit reservation overlay.
**Focused tests:** 11 AP trampoline loader source-contract tests have been added. These test the control-flow contracts only; they do not execute UEFI firmware or NASM machine code.
**Host validation:** all five bounded groups passed independently: `check-audit`, `check-boot`, `check-build-transaction` (8 tests), `check-firmware`, and `check-memory`. The audit checked 37 NASM source/object pairs, one separately packaged flat image, 106 exported symbols, and 84 call-entry stack checks. The aggregate `make check` was not run as one command.
**Activation boundary:** the loaded page is not identity-map validated for an AP root, `ap_trampoline_prepare` is not called by startup, no per-AP stack is allocated, and no APIC ICR write or INIT/SIPI delivery occurs. The machine remains BSP-only.
**Native NASM assembly/link:** blocked until NASM is available; `make native-build` stopped during prerequisite preflight.
**QEMU/OVMF boot:** not performed; QEMU and OVMF are required.

### Implemented

1. Extended the loader/kernel BootInfo ABI to version 2 and 176 bytes with the low trampoline physical base and size.
2. Loaded only an exact 4096-byte trampoline file to one `EfiLoaderData` page in the SIPI-compatible physical range; short reads are accumulated and oversized files are rejected using a separate one-byte probe buffer.
3. Validated the AP image header fields and canonical EMPTY mailbox before publishing the range. Kernel entry rejects malformed, misaligned, or out-of-range metadata.
4. Added the low page as a fifth explicit boot-owned reservation so the future usable-memory plan cannot allocate it.
5. Added 11 focused source-contract tests and updated protocol, memory-inventory, AP trampoline, and APIC documentation.

### Validation and safety boundary

The focused loader, boot-protocol, memory-inventory, and ECAM reservation tests run on the host and validate source/reference contracts only. NASM is unavailable, so the modified UEFI loader, flat AP image, and kernel have not been assembled or linked. QEMU and OVMF are unavailable, so the low-memory allocation/read path has not been exercised under firmware. No AP is started, no APIC ICR write is performed, and no USB or target SSD is accessed. Project Assembly remains an early OS bootstrap, not an installable desktop OS.

## Previous milestone — AP trampoline image and mailbox preparation (Milestone 75)

**Source implementation:** added a 4 KiB standalone position-independent SIPI image and `ap_trampoline_prepare`. The preparer requires the owner-held global paging mutation lock with IF=0, validates disjoint/canonical request and topology records, verifies the single enabled MADT target, invokes read-only low-page/root provenance callbacks, publishes a single-flight mailbox, and adds the SIPI vector to the validated command template.
**Focused tests:** 73 AP trampoline reference/source-contract tests pass; 15 artifact-verifier tests pass, including synthetic valid/corrupt trampoline images. The APIC discovery and startup-order suites also pass in their existing groups.
**Host validation:** all five bounded groups passed independently: `check-audit`, `check-boot`, `check-build-transaction`, `check-firmware`, and `check-memory`. The audit checked 37 assembly source/object pairs, one separately packaged flat NASM image, 106 exported symbols, and 84 call-entry stack checks. Python tests do not execute the NASM implementation.
**Native NASM assembly/link:** blocked until NASM is available.
**QEMU/OVMF boot:** not performed; QEMU and OVMF are required.
**AP startup / IPI delivery / APIC MMIO mapping / IDT vector installation / AP online admission:** remain disabled; the machine remains BSP-only.

### Implemented

1. Added `AP_TRAMPOLINE_IMAGE_HEADER`, `AP_TRAMPOLINE_MAILBOX`, and `AP_TRAMPOLINE_REQUEST` ABIs. The image is exactly one SIPI page, with an immutable header at offset 16 and mailbox at offset 64.
2. Added `boot/ap_trampoline.asm`, a BITS16/BITS32/BITS64 bridge that derives its physical base from SIPI CS, checks the mailbox/target APIC ID, atomically claims READY, validates APIC/MSR/x2APIC mode, sets PAE and optional LA57, loads a nonzero CR3 root below 4 GiB, enables EFER.LME/NXE and CR0.PG, then hands off to the future kernel AP entry with CPU-local/APIC/generation arguments.
3. Added `ap_trampoline_prepare`. It revalidates the APIC sequence and complete MADT topology, requires exactly one enabled target and BSP, checks low image page bounds, root/image non-aliasing, canonical record/callback addresses, and nonzero generations. Both callbacks are trusted bounded read-only validators. The caller must own the shared global mutation lock with interrupts disabled; the helper fills the mailbox, publishes READY last, and then writes the SIPI vector into the command template. It never writes an APIC register or sends an IPI.
4. Updated `build.sh` to assemble the image as a standalone flat binary, enforce its 4096-byte size, and package it as `EFI/PROJECT/APTRAMP.BIN`. The preparer object is included in both kernel link paths. `verify_artifacts.py` verifies the image header and canonical empty mailbox.
5. Added `docs/AP_TRAMPOLINE.md`, updated `docs/APIC_DISCOVERY.md`, and integrated the focused tests into `make check`. At the end of v75, the bootloader did not yet load/copy the image; that gap is addressed by milestone 76. The ICR sender, INIT/SIPI transport, AP IDT handler, and per-CPU descriptor/TSS initialization remain unimplemented.

### Validation and safety boundary

The reference/source-contract suites check topology, single-flight mailbox preparation, the low-page/CR3 bridge constraints, APIC mode and feature checks, canonical pointers, lock ownership, the standalone image build rule, and artifact header/mailbox validation. The source-only audits verify the build manifest, ABI, linker layout, position-independence, and startup disconnection. The transactional-build fixture now emits a 4096-byte placeholder for the flat image and all eight preservation/rollback tests pass. NASM is unavailable, so the image and kernel assembly have not been assembled or natively linked. QEMU and OVMF are unavailable, so no firmware boot, INIT/SIPI delivery, AP startup, or multicore execution is claimed. The image was not loaded at v75; milestone 76 loads and reserves it, but the image and AP-local qualification gate remain uncalled by startup. The AP secondary entry must normalize remaining CR0/CR4/EFER policy, install permanent GDT/IDT/TSS state, and verify root state before online admission. No USB or target SSD was accessed or modified. Project Assembly remains an early OS bootstrap, not an installable desktop OS.

## Previous milestone — retired-root finalization gate (Milestone 71)

Added `paging_root_set_finalize_retired` for an already-empty retired root. It verifies the inactive PCID-0 root, empty mapping ledger, zero release-failure counter, exact root ownership, and all 512 root entries before calling the allocator's root-page release callback while the descriptor remains registered. A failed release preserves the root; successful release removes the descriptor and marks the space DESTROYED. Caller-owned metadata is not released. The focused finalizer suite passed 38 cases.

## Previous milestone — boot-time page-table root inventory (Milestone 69)

**Source implementation:** added; initial root scan and empty MMIO registry initialization are connected to startup
**Reference/source-contract tests:** 29 focused root-set tests passed
**Host validation:** all five bounded groups passed independently; aggregate `make check` did not complete within its execution window
**Native NASM assembly/link:** blocked; NASM unavailable
**QEMU/OVMF boot:** not performed; QEMU and OVMF unavailable
**CR3 activation / ECAM mapping / device access:** intentionally disabled

The inherited firmware root is validated against the preserved UEFI memory map and
fully scanned before the root inventory is sealed and the empty MMIO registry is
initialized. Fully built inactive roots register before address-space build seal.
The inventory is firmware-root-active only and remains BSP-only; activation,
SMP/AP synchronization, and complete root teardown remain future work.

---

## Previous milestone — exclusive physical-MMIO resource registry (Milestone 65)

**Source implementation:** added; linked into both kernel outputs, disconnected from startup
**Reference/source-contract tests:** 22 passed
**Native NASM assembly/link:** pending; NASM is unavailable in this environment
**QEMU/OVMF boot:** not performed; QEMU and OVMF are unavailable
**Physical MMIO mapping/device access:** intentionally disabled

### Implemented

1. Added `MMIO_REGISTRY_INFO`, `MMIO_REGISTRY_ENTRY`, and
   `MMIO_REGISTRY_HANDLE` ABIs plus `mmio_registry_init`,
   `mmio_registry_claim`, `mmio_registry_release`, and
   `mmio_registry_validate`.
2. Initialization accepts 1–64 caller-owned slots, validates aligned/disjoint
   storage extents and non-wrapping pointer arithmetic, clears the header and
   records, and publishes READY only after initialization is complete.
3. Claims require nonzero owner keys, recognized resource kinds, and nonzero
   page-aligned half-open ranges. An atomic compare-exchange spin lock
   serializes all ledger mutation and validation.
4. Any overlap is rejected regardless of owner; adjacent intervals are
   allowed. Full-ledger validation checks each active record, free-slot
   zeroing, count consistency, pairwise non-overlap, and unique generations.
5. Successful claims issue a monotonically increasing 64-bit generation;
   generation zero and wrap are refused. Release requires the exact slot,
   generation, and owner tuple, then clears both record and caller token.
6. Added 22 Python reference/source-contract tests and documented the registry
   ABI, preconditions, concurrency limits, and hardware-access boundary in
   `docs/MMIO_RESOURCE_REGISTRY.md`.

### Runtime and safety boundary

This registry provides exclusive bookkeeping only. It is not proof of MMIO
provenance, MAXPHYADDR validity, effective UC memory type, host-bridge resource
ownership, or absence of page-table aliases. An ECAM caller must first pass the
previous width, cache-policy, and UEFI memory-map ownership preflights. A claim
does not install a mapping and is not permission to dereference MMIO. The
registry is not initialized or called by startup, and no hardware registers,
USB devices, or target SSD are accessed. The spin lock is intended for short
bounded operations; interrupt-context reentrancy and scheduler lock ordering
remain future design work.

---

## Previous milestone — PCIe ECAM UEFI MMIO ownership preflight (Milestone 64)

Added `pcie_ecam_validate_resource_ownership` to bind a complete MCFG aperture
to exactly one UC-capable EFI MMIO descriptor. It rejects partial inventories,
all other intersecting descriptors (including RAM aliases), split descriptors,
and intersections with any of the four explicit boot reservations. The source
and reference suite had 32 passing tests. This is a provenance check only; it
does not reserve the range or map/dereference ECAM.

---

## Previous milestone — PCIe ECAM UC aperture-policy preflight (Milestone 63)

Added a full-aperture preflight that binds MCFG extent, CPU physical-address
width, active cache-mode snapshot, and a live IA32_PAT re-read. It requires
PAT[3]=UC and the expected PAT[0]=WB contract before accepting the designated
4-KiB/2-MiB PAT-index-3 selector. The routines are read-only and do not install
mappings or access PCI configuration space.

---

## Historical milestone — PCIe ECAM physical-address-width validation (Milestone 62)

**Source implementation:** complete
**Reference-model/source-contract tests:** 13 passed
**Host validation groups:** all five passed separately; aggregate `make check` exceeded the execution window during the firmware group on its second ECAM test
**Native NASM assembly/link:** blocked because NASM is unavailable
**QEMU/OVMF boot:** not performed because QEMU and OVMF are unavailable
**Hardware ECAM access:** intentionally disabled

### Implemented

1. Added `pcie_ecam_validate_physical_address`, which validates a candidate
   64-bit physical address against the `MAXPHYADDR` value recorded by
   `cpu_detect` in `CPU_INFO`.
2. Rejects a null CPU snapshot, a snapshot that does not report extended CPUID
   leaf `0x80000008`, and physical-address widths outside the supported 36–52
   bit range.
3. Uses the half-open physical-address range `[0, 2^MAXPHYADDR)` and rejects
   the first address at or above that limit.
4. Links the validator into both the flat kernel and relocation-preserving ELF
   outputs without changing startup or activating the validator.
5. Adds 13 independent reference-model and source-contract tests for boundary,
   missing-leaf, invalid-width, and non-MMIO behavior; the complete five-group
   host validation sequence passed when each group was run separately.

### Runtime and safety boundary

The validator is numeric range checking only. It does not map, dereference, or
write ECAM MMIO, alter paging, or access PCI configuration. A future ECAM
backend must call it on every calculated address and separately prove an
appropriate UC mapping and resource ownership before access. No USB or SSD is
accessed; paging activation remains disconnected from startup.

---

## Previous milestone — PCIe ECAM address calculation (Milestone 61)

Added `pcie_ecam_calculate_address`, which finds an MCFG allocation matching a
segment and bus and calculates a physical ECAM configuration address. It
validates inventory flags/count, BDF bounds, dword-aligned register offsets
within the 4 KiB function configuration space, allocation base alignment, bus
ordering, reserved fields, and non-wrapping end/address arithmetic. The helper
is arithmetic-only and is not called by startup. Thirteen reference-model and
source-contract tests passed at release. Native NASM assembly/link and
QEMU/OVMF boot remain unperformed; hardware ECAM access remains disabled.

---

## Previous milestone — bounded host-validation groups (Milestone 56)

**Validation targets:** split into four independently runnable groups
**Coverage-integrity regression tests:** 3 passing
**Source/build/boot/firmware/memory groups:** passing separately
**Native NASM assembly/link:** blocked because NASM is unavailable
**Actual QEMU/OVMF boot:** blocked because QEMU and OVMF are unavailable
**Target hardware:** not tested

### Implemented

1. Split the host-side gate into `check-audit`, `check-boot`, `check-firmware`, and `check-memory`; `make check` remains the aggregate entry point.
2. Added `tools/test_check_groups.py`, which verifies the aggregate dependency list, all 34 test scripts are scheduled exactly once, and compile/shell syntax checks remain in the audit group.
3. Split the hosted CI workflow into four named test steps so a failed group is identified directly while artifact upload remains unconditional.
4. Documented the bounded targets in the repository README.

### Runtime and validation boundary

All four groups passed when run separately. The aggregate prerequisites were
verified by the group-integrity test; the full aggregate target was not run as
a single command in this execution window. Source/reference tests do not
replace NASM assembly/link or QEMU/OVMF execution. No USB or SSD was accessed,
and paging activation remains disconnected from startup.

---

## Previous milestone — bounded UEFI kernel-file reads (Milestone 55)

**Source changes:** complete
**Focused bootloader regression tests:** passing (6 tests)
**Source/build-manifest audits:** passing
**Native NASM assembly/link:** blocked because NASM is unavailable
**Actual QEMU/OVMF boot:** blocked because QEMU and OVMF are unavailable
**Target hardware:** not tested

### Implemented

1. Replaced the bootloader's single `EFI_FILE_PROTOCOL.Read` call with a bounded read loop that accumulates short successful reads until EOF.
2. Advances the destination pointer by the number of bytes already received, preventing later chunks from overwriting earlier data.
3. Rejects a firmware-reported byte count larger than the requested chunk and rejects files that reach the 4 MiB allocation ceiling.
4. Preserves the existing empty-file and kernel-header checks after the complete file has been read.
5. Added six source-level regression tests and integrated them into `make check`.

### Runtime and validation boundary

The tests verify source structure; they do not execute UEFI firmware or assemble NASM. Native assembly/link, QEMU/OVMF boot, and target-hardware validation remain mandatory. No USB or SSD was accessed. Paging activation remains disconnected from startup.

---

## Previous milestone — ELF symbol binding boundary validation (Milestone 54)

**Source changes:** complete
**Relocation parser regression tests:** passing (25 tests)
**Native NASM assembly/link:** blocked because NASM is unavailable
**Actual QEMU/OVMF boot:** blocked because QEMU and OVMF are unavailable
**Target hardware:** not tested

### Implemented

1. Validated ELF identification version, ELF header size, program-header entry
   size, section-header entry size, and section-table offset alignment.
2. Required the null section at index zero to contain only zero fields.
3. Rejected duplicate required kernel output sections and non-power-of-two
   section alignment values.
4. Validated symbol-table alignment, linked string tables, null symbol, and
   symbol section indices.
5. Enforced the ELF `sh_info` local-symbol prefix: the prefix must include the
   null symbol, contain only local symbols, and be followed only by non-local
   symbols.
6. Added regression tests for malformed ELF headers, section tables, symbol
   indices, null symbols, and local/non-local binding boundaries.
7. Documented the supported relocation model and parser validation boundary in
   `docs/ELF_RELOCATION_AUDIT.md`.

### Runtime and validation boundary

These changes harden the host-side ELF parser only. They do not alter kernel
runtime behavior, activate paging, or prove that the NASM source assembles. The
latest verified repository baseline is Milestone 54 (`0b0ce31`). Native
assembly/link, a real QEMU/OVMF boot, and target-hardware validation remain
mandatory. Do not install or boot this project on the target PC before those
gates pass.

---
## Previous milestone — finalized ELF relocation verification (Milestone 51)

**Source implementation:** complete
**Host-side checks:** passing at release
**Native NASM assembly/link:** blocked because NASM was unavailable
**Actual QEMU/OVMF boot:** not performed
**Target hardware:** not tested

### Implemented

1. Linked a diagnostic ELF with retained relocation records using LLD
   `--emit-relocs` alongside the flat kernel image.
2. Added `tools/check_relocations.py` to parse ELF64 relocation records and
   enforce PC-relative relocations in allocated kernel sections, with exactly
   two approved image-header absolute fields.
3. Verified the entry symbol, image file end, runtime footprint, W^X section
   classes, BSS extent, relocation targets, and symbol resolution.
4. Integrated relocation artifact verification into the native build and
   regression suite.

### Runtime and validation boundary

The release passed 199 automated unit-test cases across 16 suites and
synthetic LLD relocation smoke tests. The actual project NASM assembly/link was
blocked before assembly because NASM was unavailable. QEMU/OVMF were also
unavailable, so no real VM boot was performed. No USB or target SSD was
accessed. Paging/address-space activation remains disconnected from startup.

---

---

## Current milestone — automated UEFI/QEMU boot-test harness (Milestone 41)

**Harness implementation:** complete
**Host-side harness tests:** passing (`make check`), using a fake QEMU process
**Native NASM assembly/link:** blocked because NASM is unavailable
**Actual QEMU/OVMF boot:** blocked because QEMU and OVMF are unavailable
**Target hardware:** not tested

### Implemented in source

1. Added a kernel-ready COM1 marker emitted only after startup reaches the idle
   loop, plus explicit startup-halt and fatal-exception markers.
2. Added `tools/qemu_boot_test.py`, which boots the generated `build/esp`
   directory headlessly under QEMU/OVMF, copies the OVMF variable template to
   a disposable build-directory file, captures COM1 and QEMU stderr separately,
   enforces a timeout, and terminates QEMU after a readiness/failure result.
3. The harness distinguishes READY, fatal/startup halt, early QEMU exit, missing
   build artifacts, missing firmware/tool, launch error, and timeout outcomes.
4. Added `make boot-test`, which builds first and then runs the bounded boot test.
   The existing interactive `make test` target remains available.
5. Added thirteen host-side regression cases using a fake QEMU process, covering
   success, fatal marker, timeout, early exit, marker classification, and
   headless ESP-only command construction. These tests do not emulate x86 or
   substitute for a real QEMU/OVMF boot. The harness also rejects non-finite or
   non-positive timeouts, empty firmware files, and invalid explicit firmware
   paths. Automatic firmware discovery selects CODE/VARS together from the
   same installation directory; the two files are not assumed to have equal
   sizes.

### Runtime boundary

The harness has not been run against a real QEMU/OVMF environment because both
are absent, and native assembly is still blocked by missing NASM. A READY marker
will establish that the current kernel reaches its idle loop in the VM; it does
not establish graphics correctness, stable hardware operation, safe CR3
activation, installability, or target-PC compatibility. No physical disk or USB
is opened by this harness.

---

## Previous milestone — inactive address-space activation readiness (Milestone 38)

**Source integrated into build:** yes (`address_space_build.asm` was already in the kernel link)
**Python reference/source checks:** passing (`make check`)
**Assembled and linked:** not yet — NASM is not installed in the environment
**Boot-tested in a VM:** not yet
**Tested on target hardware:** not yet

### Implemented in source

1. Added `ADDRESS_SPACE_ACTIVATION_REPORT` and an explicit
   `address_space_build_prepare_activation` finalization entry point.
2. Rechecks the build seal, candidate root identity, inactive-root state,
   PCID-0 selection, and the required TLB-flush policy.
3. Requires direct-map and boot-map installers to share one page allocator;
   validates allocator range/owner bounds and the free/owned/total page
   accounting invariant.
4. Requires the live allocator generation to match the final boot-map install
   and the earlier build seal. Any subsequent owner/free-list mutation blocks
   readiness.
5. Rewalks the boot-continuity mappings and delegates final mapping-ledger,
   page-table-ownership, active-root-snapshot, and serialization checks to
   `paging_space_seal_for_activation`.
6. Seals paging-space metadata and emits a readiness report without loading
   CR3, changing control registers, or flushing the TLB.

### Runtime boundary

The new gate is opt-in and is not called by startup. Even a READY report is only
software readiness: it does not activate the address space. Native NASM
assembly/linking, QEMU/OVMF testing, and target-hardware testing remain
outstanding. Do not use this source to install or boot the OS on the target PC
until those stages pass.

---

## Earlier milestone — boot-map installer callback-state preservation (Milestone 33)

**Source integrated into build:** yes (existing boot-map installer)
**Python reference tests:** passing (`make check`)
**Source/ABI/linker checks:** passing (`make check`)
**Assembled and linked:** not yet — NASM is unavailable
**Boot-tested in a VM:** not yet — QEMU/OVMF are unavailable
**Tested on target hardware:** not yet

### Implemented in source

1. Fixed an early-failure state-corruption path in `boot_map_install`. Once
   `PAGING_EDIT_CONTEXT` passes its structural checks, the installer now saves
   the caller's target validator, cookie, and owner before validating later
   callback contexts, allocator capacity, interrupt state, or acquiring the
   install lock.
2. The common epilogue can therefore restore the original callback policy on
   every later validation or installation return, including failures before
   lock acquisition. The previous ordering could restore zero-initialized
   locals and erase the caller's policy.
3. Added a source-order regression test proving all three caller-policy fields
   are saved before later validation and lock acquisition.

### Runtime boundary

This is a correctness fix to the opt-in inactive-root installer. Startup still
calls only `boot_map_plan_build`; it does not invoke `boot_map_install`, create
or activate a replacement root, or change CR3/TLB state. The regression test
checks source ordering and does not execute NASM. `make check` passes. Assembly,
linking, QEMU/OVMF boot, and physical-hardware validation remain outstanding.
Do not use this source on the target PC yet.

---

## Previous milestone — boot-continuity mapping plan (Milestone 32)

**Source integrated into build:** yes
**Startup plan-only integration:** yes
**Python reference tests:** passing (`make check`)
**Source/ABI/linker checks:** passing (`make check`)
**Assembled and linked:** not yet — NASM is unavailable
**Boot-tested in a VM:** not yet — QEMU/OVMF are unavailable
**Tested on target hardware:** not yet

### Implemented in source

1. Added a bounded boot-continuity mapping ABI and `boot_map_plan_build`. It
   plans identity mappings for the page-separated kernel header/text/rodata/
   data+BSS sections, boot info, the preserved UEFI memory-map buffer, ACPI
   Reclaim/NVS descriptors, and the GOP framebuffer.
2. Kernel section permissions follow W^X: header and rodata are read-only/NX,
   text is read-only/executable, and data+BSS are writable/NX. Boot info and
   the memory-map buffer become read-only/NX after early discovery. ACPI is
   read-only/NX; the framebuffer is writable/NX using PAT index 3 only when it
   is proven UC. Normal RAM uses PAT index zero only after effective WB proof.
3. The planner validates boot-info ABI and raw UEFI memory-map descriptor
   version, stride, byte-count divisibility, buffer capacity, descriptor count,
   memory inventory completeness, cache policy, paging mode, canonical/physical
   bounds, and metadata non-aliasing before clearing its output records.
4. Range normalization sorts, merges only matching owner/permission ranges,
   preserves physical holes, and rejects conflicting overlaps. It records page,
   byte, owner-class, and intermediate-table totals for both four- and
   five-level paging.
5. Corrected `BOOT_MAP_PLAN_INFO` to 88 bytes to include the framebuffer-page
   counter, and corrected the early invalid-context return to avoid touching
   stack locals before the function prologue. The source checks lock down both
   the ABI offsets and that early-return path.
6. Added `boot_map_install`, initially as an opt-in operation that could
   augment a previously built direct-map root with identity ranges. M175
   supersedes that disconnected startup boundary by invoking it from
   `address_space_build_inactive` after M174's direct-map installer succeeds.
   The installer still requires an exclusive inactive root, validates table
   ownership and aliases, uses the full paging commit backend, independently
   walks every mapping, and permanently marks partial roots failed.

### Runtime boundary — historical M29 state, superseded by M175

At Milestone 29 startup called only `boot_map_plan_build`, producing a
`VALID | PLAN_ONLY` record; it did not call `boot_map_install` or combine the
direct-map and boot-continuity plans. M175 now invokes the ordered builder:
M174 installs the allocator-RAM direct map, then M175 installs and ledger-
registers the boot-continuity ranges in the same private inactive root and
records the build seal. Active firmware page tables, CR0/CR3/CR4/EFER, PAT/MTRRs,
and TLB state remain unchanged. The candidate root remains inactive and not
activation-ready because direct-map leaves are not yet in the generic lifecycle
ledger and the separate transition-readiness gate is not called.

M175's current native assembly/link and QEMU/OVMF validation is recorded in
the current implementation snapshot at the top of this document. Physical
hardware activation remains outstanding.

---

## Current milestone — effective PAT/MTRR cache-policy verification (Milestone 29)

**Source integrated into build:** yes
**Python reference tests:** added and passing (`make check`)
**Source/ABI checks:** passing (`make check`)
**Assembled and linked:** not yet — NASM is unavailable
**Boot-tested in a VM:** not yet — QEMU/OVMF are unavailable
**Tested on target hardware:** not yet

### Implemented in source

1. Added a bounded 152-byte cache-policy record and normalized 24-byte
   variable-MTRR range records. CPU discovery now records CPUID.MTRR and
   CPUID.PAT support.
2. Added `cache_policy_capture`, which reads IA32_PAT, IA32_MTRRCAP,
   IA32_MTRR_DEF_TYPE, enabled fixed MTRRs, and bounded variable MTRRs using
   RDMSR only. It validates address masks, range sizes, alignment, reserved
   encodings, variable-range capacity, and the active paging/physical-width
   context.
3. Added `cache_policy_range_is_wb`, which segments requested physical
   intervals at fixed- and variable-MTRR boundaries, applies the defined MTRR
   overlap rules, and accepts only intervals whose MTRR type is WB when PAT
   entry zero is WB.
4. Requires CR0.PG=1 and CR0.CD=CR0.NW=0, and rechecks those live bits against
   the captured snapshot before each range proof. PAT UC- is accepted as a PAT
   type; MTRR fields accept only UC, WC, WT, WP, or WB. PAT WC is independent
   of MTRR WC capability.
5. Added `direct_map_validate_cache`, which revalidates every planned allocator
   extent, checks metadata non-aliasing and physical-width consistency, and
   sets `DIRECT_MAP_FLAG_CACHE_WB_VERIFIED` only after every interval passes.

### Runtime boundary

This is a read-only cache-policy snapshot and a proof over the current
processor's MTRR/PAT state. It does not write PAT or MTRRs, change CRs, install
PTEs, activate a direct map, modify TLB state, or authorize dereferencing any
prospective direct-map address. The direct-map record remains
`DIRECT_MAP_FLAG_PLAN_ONLY` even when its effective-WB proof flag is set. A
future mapping/activation backend must recapture and compare cache policy on
each processor that will access the range, enforce PAT index zero in the leaf
entries (PWT=PCD=PAT=0), and revalidate cache mode immediately before use.

Python tests model policy decisions; they do not execute RDMSR or the NASM
implementation. NASM is unavailable and package-repository DNS resolution
failed, so assembly/link validation is outstanding. QEMU/OVMF and physical
hardware testing are also outstanding.

---

## Milestone 24 — inactive-root 4-KiB page-table commit

**Source integrated into build:** yes
**Python reference tests:** added and passing (`make check`)
**Source/ABI checks:** passing (`make check`)
**Assembled and linked:** not yet — NASM is unavailable
**Boot-tested in a VM:** not yet — QEMU/OVMF are unavailable
**Tested on target hardware:** not yet

### Implemented in source

1. Added a 72-byte `PAGING_COMMIT_CONTEXT` ABI with explicit callbacks for the
   inactive-tree edit context, live active paging snapshot, exclusive table
   ownership validation, writable alias resolution, and serialization lock.
2. Added `paging_commit_map_4k`, which revalidates the full 112-byte mapping
   plan under a shared non-blocking lock and checks that the target root is not
   the currently active CR3 root.
3. Requires interrupts disabled, validates root and parent page-table
   ownership/exclusivity, obtains a writable alias, and independently walks
   the alias through the active address space to verify exact physical
   translation and present/supervisor/RW permissions.
4. Installs one aligned 64-bit leaf PTE only when the existing hierarchy is
   complete and the selected leaf qword is exactly zero. Marks the plan
   committed after the single store. No failure-capable step follows the store.
5. Rejects active-root edits, missing intermediate tables, stale plans, owner
   failures, busy locks, IF-enabled callers, and invalid writable aliases.
6. Adds a Python reference model, source/ABI checks, build integration, and
   `docs/PAGING_COMMIT.md`.

### Runtime boundary

This is an actual page-table write, but only to an inactive, kernel-owned tree
with an already-existing PT page. It does not allocate intermediate tables,
unmap, demote huge pages, activate CR3, or invalidate the TLB. The table-owner
callback must prove that the root and modified parent page are exclusive to
the inactive tree. The writable-alias callback must guarantee WB normal RAM;
the walker independently verifies translation and architectural RW/supervisor
permissions but does not derive PAT/MTRR cache type. The backend is linked but
not called at startup. No new access-registry entry is registered and page
zeroing remains disabled. Python reference tests and source checks do not
execute the NASM code. NASM is unavailable, so assembly/link validation and
QEMU/OVMF/physical boot tests remain outstanding.

---

## Current milestone — read-only 4-KiB page-map preflight (Milestone 23)

**Source integrated:** yes
**Python reference tests:** added and passing (`make check`)
**Assembly source and ABI checks:** passing (`make check`)
**Assembled and linked:** not yet — NASM is unavailable
**Boot-tested in a VM:** not yet — QEMU/OVMF are unavailable
**Tested on target hardware:** not yet

### Implemented in source

1. Added `PAGING_EDIT_CONTEXT` and `PAGING_EDIT_PLAN` ABIs. The context
   requires a read-only page-table resolver and a separate target-page policy
   callback that verifies allocator ownership and mapping eligibility.
2. Added `paging_plan_map_4k`, which validates one aligned 4-KiB virtual/physical
   page pair, four-/five-level paging context, MAXPHYADDR, NXE, canonicality,
   and the requested RW/US/NX policy.
3. The planner walks the existing hierarchy read-only, checks each complete
   table-page alias, rejects present leaf conflicts and nonzero non-present
   slots, refuses huge-page demotion, and refuses to widen permissions on
   existing ancestors.
4. The output includes every root-to-leaf index, a proposed leaf PTE, the
   physical parent-table page, the first missing level (if any), target owner,
   and root/CR3 snapshots for a future commit-stage revalidation.
5. Added a Python reference model and tests for four-/five-level plans,
   missing-table depth, owner callback failures, mapping conflicts, huge-page
   rejection, ancestor permissions, address limits, NXE, and malformed aliases.

### Runtime boundary

This milestone is a preflight planner, not a page-table editor. It does not
allocate or zero intermediate tables, acquire writable table-page aliases,
write a paging entry, change CR0/CR3/CR4/EFER, execute `INVLPG`, or register a
writable page-access window. A future commit backend must revalidate the full
path, CR3/PCID, allocator generation, target ownership/cache policy, and
concurrency before mutation. The existing UEFI identity resolver is read-only
and cannot be reused as a writable alias provider. The planner is not called
during startup; page zeroing remains disabled.

### Implemented in source

1. Added `paging_resolve_uefi_identity`, a callback that returns an identity
   alias only for a complete page-table page contained in a valid UEFI memory
   descriptor of a known RAM-like type (Loader, Boot Services, Runtime
   Services, Conventional, ACPI Reclaim, or ACPI NVS).
2. Requires descriptor version 1 and treats WB as the sole advertised
   cacheability capability; it rejects EFI read-protected (RP), persistent
   (NV), specific-purpose (SP), CPU-crypto, hot-pluggable, and ISA-specific
   attributes. UEFI descriptor attributes are capabilities, not necessarily
   the active memory settings; WB does not prove effective PTE/PAT/MTRR cache
   type.
3. Relies on the inherited UEFI x64 identity mappings before
   `SetVirtualAddressMap()`; the current bootloader never calls that service.
   The resolver validates descriptor stride/size/version, map bounds, page
   alignment, full-page containment, canonical address range, and arithmetic
   overflow.
4. Added a resolver cookie carrying the validated boot-information and paging
   context records. After validating the boot block, startup walks its own BSS
   paging-context record and requires an identity translation that is present
   and supervisor-only before marking the resolver as validated.
5. Added reference tests for supported/rejected EFI types, WB/RP and other
   capability filters (including read-only capabilities), descriptor version,
   page containment, four-/five-level
   canonical limits, malformed map metadata, descriptor overflow, and pointer
   arithmetic. Updated source/ABI checks and paging documentation.

### Runtime boundary

The resolver is used only for a read-only startup walk of the kernel's own BSS
record. It does not register page-access windows, zero pages, modify page tables,
change CR0/CR3/CR4/EFER, or invalidate the TLB. If the firmware page-table root
or any intermediate table is not contained in an eligible descriptor, the walk
fails and the access registry remains empty. The WB attribute filter is not a
proof of current cache settings; descriptor eligibility is not a substitute for
runtime firmware testing or full cache/access-policy analysis.

The UEFI identity mapping assumption is valid only while
`SetVirtualAddressMap()` has not been called. The bootloader does not call it.
The Python tests are reference models and do not execute NASM. NASM is
unavailable, and no VM or physical-hardware boot has occurred.

---

## Milestone 21 — read-only x86-64 paging inspection

**Source integrated:** yes
**Python reference tests:** passed (`make check`)
**Assembled:** not yet — NASM unavailable
**Boot-tested:** not yet — QEMU/OVMF unavailable

Added CR0/CR3/CR4/EFER capture and a read-only four-/five-level page-table
walker for 4-KiB, 2-MiB, and supported 1-GiB leaves. The walker validates
canonical addresses, present bits, MAXPHYADDR, NXE, huge-page placement and
alignment, and effective permissions. At M21 it required an external trusted
table-page resolver and was not called during startup. M174 later uses the
walker for independent verification of the allocator-RAM direct map in a
private inactive root through the constrained UEFI identity resolver.

---

---

## Milestone 20 — verified physical access contract and guarded zeroing

**Source integrated:** yes
**Python reference tests:** passed (`make check`)
**Assembled:** not yet — NASM unavailable
**Boot-tested:** not yet — QEMU/OVMF unavailable

Milestone 20 added a 256-entry physical-to-virtual access registry tied to the
allocator generation. A trusted backend must verify mappings as present,
writable, normal RAM, and write-back before registration. The guarded zero
routine requires current ownership and one unambiguous mapping covering the
entire request. The registry initializes empty, and no boot path zeroes pages.

---

## Milestone 17 — physical usable-range planning

**Source integrated:** yes
**Python reference tests:** passed (`make check`)
**Assembly source and ABI checks:** passed (`make check`)
**Assembled:** not yet — NASM is unavailable
**Boot-tested in a VM:** not yet — QEMU/OVMF are unavailable
**Tested on target hardware:** not yet

### Implemented in source

1. Added a bounded `MEMORY_USABLE_INFO` summary and 16-byte usable-range ABI,
   with a maximum of 1024 output ranges.
2. Added `memory_map_plan_usable`, which accepts only a complete, non-partial,
   non-truncated inventory with every descriptor record retained and all four
   explicit boot reservations present.
3. Subtracts every non-conventional or EFI-runtime-attributed firmware
   descriptor and all boot overlays from each conventional-memory candidate.
   Runtime-attributed regions are withheld even if an inconsistent descriptor
   also carries the conventional type. Explicit reservations are rounded
   outward to 4 KiB page boundaries before subtraction.
4. Handles whole-range removal, left/right trimming, and interior splitting.
   Overlapping conventional descriptors are rejected instead of producing
   duplicate physical-page candidates.
5. Sorts successful output by physical address, merges adjacent intervals, and
   records checked total bytes/pages. Overflow, malformed metadata, or output
   capacity exhaustion leaves the result invalid.
6. Integrates the planner after memory-map inventory and before ACPI startup
   consumers; adds serial status messages, a Python reference model, source/ABI
   checks, and dedicated documentation.

This produces only a candidate-range plan. It does not allocate or free pages,
zero memory, reclaim firmware memory, prove active virtual mappings, or modify
page tables, CR3, or TLB state. The Python tests model the policy and do not
execute NASM code.

---

## Milestone 16 — typed physical-memory inventory and boot reservations


**Source integrated:** yes
**Python reference tests:** passed (`make check`)
**Assembly source and ABI checks:** passed (`make check`)
**Assembled:** not yet — NASM is unavailable
**Boot-tested in a VM:** not yet — QEMU/OVMF are unavailable
**Tested on target hardware:** not yet

### Implemented in source

1. Replaced the old conventional-memory-only summation loop with a bounded
   descriptor inventory that validates the map size, pointer arithmetic,
   descriptor stride, entry page counts, page alignment, and physical-end math.
2. Preserves up to 512 typed EFI descriptor records (type, flags, base, length,
   attributes) while continuing to count and total all valid descriptors when
   the detail array reaches capacity.
3. Classifies only `EfiConventionalMemory` as a future allocation candidate;
   all other and unknown memory types remain reserved. Captures unusable,
   MMIO, ACPI, persistent, unaccepted, and runtime classifications.
4. Tracks rejected entries, truncation, aggregate byte totals, and counter
   overflow without silently wrapping summary values.
5. Adds explicit reservation overlays for the kernel image including BSS, the
   boot information block, the UEFI memory-map buffer, and the GOP framebuffer.
6. Integrates the inventory before ACPI startup consumers and uses its
   conventional-memory total to populate the existing boot-information summary.
7. Adds the fixed 104-byte summary, 32-byte range, and 24-byte reservation ABIs,
   Python reference tests, source-layout checks, startup diagnostics, and
   dedicated documentation.

This is an inventory only. It does not subtract the overlays, sort/merge ranges,
create an allocation bitmap, allocate/free pages, reclaim memory, or change page
tables. A later allocator must handle overlaps and page-round reservations before
using any conventional range. The Python tests model the policy and do not
execute the NASM code.

---

## Milestone 15 — UEFI memory-map validation for firmware tables

Source additions for this milestone:

1. A 336-byte `ACPI_INFO` record with explicit flags and pointers for the RSDP,
   RSDT/XSDT, MADT, MCFG, HPET, and FADT, plus a bounded 32-entry SSDT list.
2. RSDP signature and checksum validation, including bounded extended checksum
   handling for ACPI revision 2 or later.
3. Bounded SDT header, length, signature, and checksum validation for the root
   and child tables.
4. Read-only PCI Configuration Mechanism #1 scanning over buses 0–255,
   devices 0–31, and functions selected using the multifunction header bit.
   ACPI root traversal is capped at 256 table pointers.
5. A fixed 128-function inventory with an explicit truncation indicator.
6. Kernel startup integration, BSS records, build-script integration, and
   dedicated implementation/limitations documentation.
7. Bounded MADT parsing for xAPIC/x2APIC processors, I/O APICs,
   interrupt-source overrides, NMI records, and the optional Local APIC address
   override.
8. Bounded FADT metadata parsing with whole-table checksum validation,
   HW-reduced flag capture, legacy PM block metadata, extended PM-timer GAS,
   FACS address retention, and DSDT signature/length/checksum validation.
9. Distinct, checksum-valid SSDT table inventory, plus a validated DSDT AML
   payload address/length descriptor; generic SDT and RSDP end-pointer checks.
10. Isolated AML PkgLength decoding for all four encoded widths, with strict
    enclosing-range, field-width, minimum-size, and pointer-overflow checks.
11. Bounded AML package-term inventory and NameString parsing for selected AML
    package forms.
12. Recursive namespace inventory for Scope/Device/Processor/PowerResource/
    ThermalZone containers, Alias/External declarations, and scalar Name data.
    Method bodies remain opaque; the walker caps traversal at 256 terms and
    16 namespace levels.
13. Startup aggregation across the validated DSDT and up to 32 distinct SSDTs,
    with a 1 MiB per-table limit, a 4 MiB combined AML payload budget, per-table
    outcome counts, and a fixed 76-byte system summary record.
14. UEFI memory-map checks before RSDP/root/child SDT and DSDT dereferences,
    accepting only complete ranges contained in one ACPI Reclaim or ACPI NVS
    descriptor. The scan validates descriptor stride, size, page counts,
    alignment, and overflow before checking table-range containment.

## Milestone 22 — UEFI identity resolver for x86-64 paging

**Source integrated:** yes
**Python reference tests:** passed (`make check`)
**Assembled:** not yet — NASM unavailable
**Boot-tested:** not yet — QEMU/OVMF unavailable

Added a constrained UEFI identity resolver for complete table pages in eligible
RAM descriptors and a startup read-only walk of one kernel BSS translation.
The WB descriptor attribute is only a capability filter, not proof of effective
PAT/MTRR/PTE cache configuration. See `docs/PAGING.md`.

---

## Current source milestone history

- Milestone 1: UEFI bootloader and kernel handoff source.
- Milestone 2: GDT and 256-entry IDT foundation.
- Milestone 3: TSS and dedicated IST stacks.
- Milestone 4: bounded COM1 diagnostics.
- Milestone 5: guarded CPUID capability discovery.
- Milestone 6: ACPI table discovery and read-only PCI inventory.
- Milestone 7: MADT processor and interrupt-controller topology inventory.
- Milestone 8: MADT NMI-source and processor-local NMI inventory.
- Milestone 9: FADT metadata discovery and DSDT SDT-envelope validation.
- Milestone 10: bounded SSDT inventory and DSDT AML payload range discovery.
- Milestone 11: bounded AML PkgLength decoder foundation; no opcode evaluation.
- Milestone 12: bounded AML package-term inventory and NameString parser.
- Milestone 13: bounded AML namespace inventory with nested containers and
  selected non-package namespace terms; no method execution.
- Milestone 14: startup DSDT/SSDT namespace inventory with per-table failure
  isolation, aggregate counters, and explicit input/work budgets.
- Milestone 15: UEFI memory-map range validation for the RSDP and ACPI SDTs,
  including the DSDT referenced by FADT.
- Milestone 16: typed UEFI physical-memory inventory and explicit boot-owned
  reservation records.
- Milestone 17: fail-closed, page-aligned usable physical-memory range planning.
- Milestone 18: bounded physical allocator metadata and range-granular owner
  tracking with metadata-only claims.
- Milestone 19: owner-checked page release, partial-release splitting, and
  adjacent free-range coalescing.
- Milestone 20: allocator mutation generations, verified mapping-window registry,
  and guarded owner-checked page zeroing.
- Milestone 21: read-only four-/five-level x86-64 page-table walker.
- Milestone 22: constrained UEFI identity resolver for read-only table access.
- Milestone 23: read-only 4-KiB mapping preflight and edit-plan ABI.

## Validation performed in this workspace

- `python3 tools/check_source.py` — passed for Milestone 23.
- `make check` — passed for Milestone 23 (source checks, allocator, paging
  walker/resolver/edit-plan reference tests, and verified
  page-access reference tests, AML and UEFI memory-map reference vectors,
  Python bytecode compilation, shell syntax checks, and fixed ABI layout checks).
- `tools/test_page_allocator.py` and `tools/test_page_access.py` — generation,
  ownership, mapping invalidation, alias rejection, and all-or-nothing zeroing
  reference tests pass. These tests do not execute NASM.
- `git diff --check` — passed for Milestone 20.
- The checks are source-structure checks only. They do not assemble or execute
  NASM source.

## Build and boot blockers

- NASM is not installed in this workspace. The prior package-index attempt
  failed because DNS resolution for the configured Debian mirrors was
  unavailable. The real bootloader and kernel have therefore not been
  assembled or linked.
- QEMU and OVMF are not available here, so virtual UEFI boot testing has not
  occurred.
- No physical hardware test has occurred. Do not use this source to boot the
  target PC or write it to the SSD.

## Important technical limitations

- The kernel still executes under the firmware's existing paging context and
  has no page-table manager. The new access registry only records mappings after
  a trusted paging backend verifies them; no such backend exists yet. ACPI
  pointers are checked against ACPI Reclaim/NVS memory descriptors, but the
  kernel still relies on firmware bootstrap mappings for those reads. The
  memory-map buffer itself is trusted as bootloader-owned.
- ACPI support includes root-table discovery, bounded MADT topology extraction,
  selected read-only FADT metadata parsing, and bounded AML PkgLength,
  NameString, package-term, namespace, and DSDT/SSDT system-inventory helpers.
  The startup inventory descends into selected namespace containers, skips
  Method bodies, and supports only simple scalar Name initializers. Each table
  stops at unsupported terms while later tables continue. The pass does not
  build a complete namespace or evaluate AML,
  initialize HPET or APIC hardware, program ACPI power registers, or map PCIe
  ECAM apertures. Only the MADT record types listed in `docs/MADT_TOPOLOGY.md`
  are decoded; unknown records are skipped.
- PCI support is an inventory scan using legacy configuration mechanism #1.
  It does not use MCFG/ECAM, configure bridges, assign resources, map BARs,
  enable bus mastering, route interrupts, or initialize devices.
- PCI enumeration is bounded to 128 recorded functions; overflow is reported
  through the `truncated` field.
- Hardware interrupts remain disabled. APIC/x2APIC routing, SMP startup, and
  per-processor TSS/IST state are not implemented.
- The source still has not passed a complete NASM compile/link, a UEFI VM boot,
  or a physical hardware test. Passing structural checks is not evidence of a
  bootable OS.


## Milestone 8 — extended MADT topology parser

**Source integrated:** yes
**Source checks:** passed (`make check`)
**Assembled:** not yet
**Boot-tested in a VM:** not yet
**Tested on target hardware:** not yet

### Implemented in source

1. Bounded validation of MADT signature, 44-byte minimum header, 1 MiB maximum
   table length, pointer arithmetic, and full-table checksum.
2. Parsing of Local APIC processor records (type 0) and x2APIC processor
   records (type 9), preserving ACPI UID, APIC ID, flags, and source type.
3. Parsing of I/O APIC records (type 1), interrupt-source overrides (type 2),
   NMI source (type 3), Local APIC NMI (type 4), and x2APIC NMI (type 10).
4. Parsing of 64-bit Local APIC address overrides (type 5).
5. Hard caps of 4,096 subtables, 64 processors, 16 I/O APICs, 32 interrupt
   overrides, and 64 NMI records; capacity exhaustion sets a truncation flag.
6. Kernel startup integration and a fixed 2,856-byte summary record.

This milestone does not map or initialize APIC hardware, configure interrupt
routing or NMI delivery, start additional processors, or enable interrupts.


## Milestone 9 — read-only FADT metadata parser

**Source integrated:** yes
**Source checks:** passed in subsequent `make check`
**Assembled:** not yet
**Boot-tested in a VM:** not yet
**Tested on target hardware:** not yet

### Implemented in source

1. FADT signature, minimum/maximum length, pointer-end overflow, and complete
   checksum validation.
2. Capture of FADT revision, minor version, raw flags, `HW_REDUCED_ACPI`, SCI
   interrupt, and selected legacy PM register block addresses and lengths.
3. Capture of the extended PM-timer Generic Address Structure when present.
4. Selection of nonzero extended DSDT/FACS pointers ahead of legacy pointers.
5. Independent DSDT signature, length, pointer-end, and checksum validation.
6. Kernel startup integration, a fixed 72-byte output record, build integration,
   and dedicated documentation. The record was extended in Milestone 10 with
   validated DSDT AML payload bounds.

This milestone does not access ACPI hardware registers, use FACS, interpret AML,
initialize power-management hardware, or enter sleep/reboot/shutdown states.

## Milestone 10 — bounded SSDT inventory and DSDT AML range discovery

**Source integrated:** yes
**Source checks:** passed (`make check`)
**Assembled:** not yet
**Boot-tested in a VM:** not yet
**Tested on target hardware:** not yet

### Implemented in source

1. ACPI root discovery retains up to 32 distinct checksum-valid SSDT pointers.
2. Duplicate SSDT references are ignored; capacity exhaustion is explicitly
   reported through count, truncation state, and flags.
3. Generic SDT validation rejects pointer-end overflow before checksumming.
4. Both legacy and extended RSDP checksum ranges receive end-pointer checks.
5. A valid DSDT now exposes a bounded AML payload address and byte length in
   the expanded 88-byte `FADT_INFO` record.
6. `ACPI_INFO` has an expanded, compile-time-constrained 336-byte layout.

No AML namespace construction, method evaluation, or device initialization
is performed. SSDT and DSDT AML remain opaque byte streams to kernel startup.


## Milestone 11 — bounded AML PkgLength decoder foundation

**Source integrated into build:** yes
**Python reference vectors:** passed (12 valid cases, 9 invalid cases)
**Assembly source checks:** passed in subsequent `make check`
**Assembled:** not yet
**Boot-tested in a VM:** not yet
**Tested on target hardware:** not yet

### Implemented in source

1. Added `aml_decode_pkg_length`, a read-only NASM helper for AML's 1–4 byte
   package-length encoding.
2. It bounds the continuation bytes before reading them and enforces that the
   encoded total length includes at least its own field.
3. It checks start/end pointer arithmetic and requires the complete package to
   fit in the caller-supplied AML byte range.
4. The helper returns the total package length, encoded-field width, payload
   start, and exclusive package end, or a carry-flag error with zero outputs.
5. Added a Python reference-vector test covering encoding boundaries, maximum
   28-bit length, nonzero offsets, truncation, invalid lengths, and overruns.

This milestone does not walk AML opcodes, build a namespace, evaluate methods,
execute firmware code, or initialize devices. The helper is linked but not
called from kernel startup. The Python tests do not execute the NASM routine.


## Milestone 12 — bounded AML package-term inventory

**Source integrated into build:** yes
**Python reference tests:** passed
**Assembly source checks:** passed (`make check`)
**Assembled:** not yet
**Boot-tested in a VM:** not yet
**Tested on target hardware:** not yet

### Implemented in source

1. Hardened multi-byte PkgLength decoding by rejecting nonzero reserved lead
   bits, in addition to the existing length and enclosing-range checks.
2. Added bounded NameString parsing for root/parent prefixes, NullName,
   NameSeg, DualNamePrefix, and MultiNamePrefix, including character validation.
3. Added a non-executing package-term inventory for Scope, Method, Device,
   Processor, PowerResource, and ThermalZone package forms.
4. Validates each package length and name; validates the fixed MethodFlags,
   Processor, and PowerResource header bytes; skips each recognized package
   atomically without interpreting its body.
5. Adds a 32-byte AML_WALK_INFO summary and a hard cap of 256 top-level terms.
6. Unknown top-level opcodes stop the pass with an explicit unsupported status;
   the walker does not guess operand lengths or scan arbitrary bytes. Package
   bodies are not recursively traversed.
7. Adds Python reference-model tests for supported forms, NameString variants,
   malformed records, unsupported opcodes, and term-count limits.

The parser is linked into the kernel object list but is not invoked at startup.
The Python tests do not execute the NASM routines. NASM compilation, helper-level
execution tests, fuzzing, UEFI VM boot testing, and physical hardware testing
remain outstanding.

## Milestone 13 — bounded AML namespace inventory

**Source integrated into build:** yes
**Python reference tests:** passed
**Assembly source checks and ABI layout calculation:** passed (`make check`)
**Assembled:** not yet
**Boot-tested in a VM:** not yet
**Tested on target hardware:** not yet

### Implemented in source

1. Added `aml_walk_namespace_terms`, a separate 64-byte-summary interface with
   a 256-term cap and 16-level namespace nesting cap.
2. Added bounded recursion into the TermList bodies of Scope, Device, Processor,
   PowerResource, and ThermalZone containers. Method bodies are always skipped
   as opaque package ranges.
3. Added AliasOp and ExternalOp parsing, including bounded NameString reads and
   External argument-count validation. The External ObjectType is retained as
   raw ByteData, consistent with the ACPI grammar.
4. Added NameOp parsing for Zero/One/Ones, Byte/Word/DWord/QWord constants, and
   NUL-terminated ASCII strings. Complex initializers such as Buffer, Package,
   references, and computed expressions stop as unsupported.
5. Expanded the summary to count namespace containers, Alias, Name, and External
   terms and to report nested-container count and maximum depth.
6. Added Python reference tests for nested containers, literal types, opaque
   method bodies, malformed data, unsupported initializers, and both limits.

At Milestone 13, the namespace inventory helper was linked but not called at
startup. Milestone 14 adds a separate system-table aggregator and startup call;
the underlying parser still does not resolve namespace paths, evaluate AML,
invoke methods, parse arbitrary named objects or FieldLists, or access hardware.
The Python tests model the accepted subset and do not execute the NASM implementation.


## Milestone 14 — bounded DSDT/SSDT namespace inventory integration

**Source integrated:** yes
**Python reference tests:** passed
**Assembly source and ABI checks:** passed (`make check`)
**Assembled:** not yet — NASM is unavailable
**Boot-tested in a VM:** not yet — QEMU/OVMF are unavailable
**Tested on target hardware:** not yet

### Implemented in source

1. Added a startup call that scans the DSDT followed by ACPI discovery's bounded,
   duplicate-free SSDT list.
2. Revalidates each table signature, length, and pointer-end arithmetic before
   invoking the non-executing namespace walker. The input parsers remain
   responsible for full SDT checksum validation.
3. Caps each SDT at 1 MiB and combined AML payload bytes at 4 MiB; the SSDT list
   remains capped at 32 entries.
4. Aggregates per-table complete, unsupported, malformed, and limit outcomes,
   plus namespace object counts and maximum depth, into a 76-byte ABI record.
5. Contains unsupported or malformed AML to its own table so later SSDTs can
   still be inventoried. Aggregate-budget exhaustion is explicitly reported as
   partial/truncated.
6. Added DSDT/SSDT integration reference vectors and source checks for the
   summary layout, startup call, limits, and non-execution contract.

This pass is diagnostic only. AML method bodies are opaque and are never
evaluated. Python tests exercise a reference model, not the NASM implementation.
No NASM assembly, UEFI virtual boot, or physical hardware test has been
performed.


## Milestone 15 — UEFI memory-map validation for ACPI ranges

**Source integrated:** yes
**Python reference tests:** passed
**Assembly source checks:** passed (`make check`)
**Assembled:** not yet — NASM is unavailable
**Boot-tested in a VM:** not yet — QEMU/OVMF are unavailable
**Tested on target hardware:** not yet

### Implemented in source

1. Added `uefi_acpi_range_valid`, which validates descriptor metadata, map size,
   descriptor stride, pointer arithmetic, page counts, alignment, and complete
   containment in one ACPI Reclaim (type 9) or ACPI NVS (type 10) descriptor.
2. ACPI discovery now receives the preserved UEFI memory map. It validates the
   first 20 RSDP bytes before reading them, then validates the extended prefix
   and full declared length for revision 2 or later.
3. Root and child SDTs have their fixed headers range-checked before their
   lengths are read, then their complete table ranges are checked before
   checksumming. Invalid optional child tables are skipped.
4. FADT receives the map metadata and applies the same header/full-range
   sequence to the referenced DSDT before exposing the AML byte range.
5. Added a reference test suite for descriptor strides, ACPI/NVS membership,
   cross-descriptor ranges, malformed map metadata, page-count errors, and
   address overflow.
6. Updated build integration, source checks, and firmware-memory documentation.

This validates physical range ownership, not the active virtual mapping. The
loader-produced memory-map buffer is trusted, and the kernel still relies on the
firmware's current bootstrap identity mapping. NASM assembly and UEFI VM boot
testing remain blocked by unavailable tooling.


## Milestone 20 — verified physical access registry and guarded page zeroing

**Source integrated:** yes
**Python reference tests:** passed
**Assembly source and ABI checks:** passed (`make check`)
**Assembled:** not yet — NASM is unavailable
**Boot-tested in a VM:** not yet — QEMU/OVMF are unavailable
**Tested on target hardware:** not yet

### Implemented in source

1. Expanded allocator metadata with a monotonically increasing generation. Every
   successful claim/release changes the generation; it cannot wrap.
2. Added a bounded mapping registry for allocator-owned physical extents. It
   requires the paging backend to verify actual PTE presence, write permission,
   normal-RAM classification, and write-back cache policy before calling the
   trusted registration function.
3. Validates canonical 48-bit virtual ranges, page alignment, arithmetic,
   owner-ledger containment, sorted virtual windows, and overlap rejection.
4. Added guarded page zeroing through exactly one registered virtual window.
   It rechecks current ownership, allocator generation, mapping flags, complete
   range containment, and canonical virtual endpoints before writing.
5. Every allocator mutation invalidates older mapping registrations. Ambiguous
   physical aliases are rejected for zeroing. Missing page coverage fails
   before the reference model mutates any backing page.
6. Initializes the registry empty at startup and adds build, ABI, source, and
   Python reference-test integration.

No mapping is registered by current startup code and `page_access_zero_owned`
is not called at boot. Thus the project still does not zero physical pages at
runtime. A real page-table manager must verify PTEs and register mappings before
this API can be used. These source checks do not assemble or execute NASM.

---

## Milestone 19 — owner-checked physical page release and coalescing

**Source integrated:** yes
**Python reference tests:** passed
**Assembly source and ABI checks:** passed (`make check`)
**Assembled:** not yet — NASM is unavailable
**Boot-tested in a VM:** not yet — QEMU/OVMF are unavailable
**Tested on target hardware:** not yet

### Implemented in source

1. Added `page_allocator_release`, which requires the released interval to be
   contained in one owner record and requires the caller's owner tag to match.
2. Exact release removes the owner record; left/right edge releases trim it;
   interior releases split it and fail before mutation when owner capacity is full.
3. Released pages are inserted into the sorted free list and coalesced with the
   previous extent, next extent, or both. A disjoint insertion is capacity-checked.
4. Before mutation, validates free/owned totals, every free and owner record,
   owner-owner overlap, owner-free overlap, range arithmetic, and target ownership.
5. Double-free/unowned ranges and owner mismatches have distinct error results.
   Failed operations change only `last_error`, not the ledgers or page counters.
6. Expanded the Python reference model and source checks for trims, splits,
   owner validation, coalescing, capacity failures, and transactional rejection.

This remains an extent-based metadata allocator. It does not zero pages, map
physical memory, create page tables, or provide locking/SMP synchronization.
The NASM routines are not assembled or executed by the Python reference tests.


## Milestone 25 — transactional missing-table page-map commit

**Source integrated:** yes
**Python reference tests:** passed
**Source/ABI/build-script checks:** passed (`make check`)
**Assembled:** not yet — NASM is unavailable
**Boot-tested in a VM:** not yet — QEMU/OVMF are unavailable
**Tested on target hardware:** not yet

### Implemented in source

1. Added `PAGING_TABLE_ALLOC_CONTEXT` with explicit allocate and rollback-release
   callbacks for one fresh `PAGE_OWNER_PAGE_TABLE` page at a time.
2. Added `paging_commit_map_4k_full`, which supports missing intermediate-table
   depths in both four-level and five-level page tables, up to four new tables.
3. Every new page is owner-validated, resolved through a writable alias,
   independently walked through the live active root, and zeroed before it is
   linked into the inactive tree.
4. The backend revalidates the full plan, active CR0/CR3/CR4/EFER snapshot,
   existing and new page ownership, writable aliases, and every zero link/leaf
   slot immediately before publication.
5. It publishes parent links top-down and the final leaf only after all
   failure-prone work has completed. Pre-publication failures release pages in
   reverse order; failed release is reported as an unlinked leak.
6. The backend does not edit the active root, switch CR3, execute `INVLPG`,
   or modify CR0/CR4/EFER. M174 later wires it into startup through the direct-map
   installer, which commits only into a private inactive root.
7. The root ownership/lifecycle callback must prove the root has never been
   activated, or guarantee all associated PCID translations are flushed before
   the next activation. Inactivity alone is not enough to exclude stale TLB
   entries.

The new Python model tests cover four-/five-level construction, allocation depth,
permission flags, zero-before-link, stale plans, owner/alias failures, reverse
rollback, release failure/leak reporting, inactive-root/IF/lock guards, and no
TLB operation. These tests do not execute NASM.

## Milestone 26 — verified address-space mapping lifecycle ledger

**Source integrated:** yes
**Python reference tests:** passed
**Source/ABI/build-script checks:** passed (`make check`)
**Assembled:** not yet — NASM is unavailable
**Boot-tested in a VM:** not yet — QEMU/OVMF are unavailable
**Tested on target hardware:** not yet

### Implemented in source

1. Added a bounded, sorted mapping ledger to `PAGING_SPACE_INFO`, including
   owner ID, mapping policy, PCID-0 identity, generation, activation generation,
   and the target physical-address width.
2. Added initialization checks for target/active paging-mode agreement, root
   ownership, metadata-array canonicality, range overflow, and aliasing between
   the mapping array and the space/context/paging-info records.
3. Added `paging_space_register_verified`, which snapshots request data before
   callbacks, checks every page's physical owner, walks each target translation,
   requires exact effective permissions and 4-KiB leaf size, and rejects global
   leaves. It revalidates the active architectural snapshot before ledger
   insertion and increments the mapping generation.
4. Added `paging_space_unregister_unmapped`, which accepts only an exact whole
   ledger record, verifies the owner remains valid, and independently confirms
   every virtual page is absent before removing the bookkeeping record.
5. Added `paging_space_seal_for_activation`, which takes an expected generation,
   revalidates root ownership and the active CR state under the shared lock, then
   seals the immutable PCID-0 ledger while retaining an explicit future
   TLB-flush requirement.
6. All mutations require interrupts disabled and the shared serialization lock.
   The module is linked into the kernel but is not called by startup.

The lifecycle ledger is metadata-only. `paging_space_unregister_unmapped` does
not clear page-table entries, issue TLB invalidation, reclaim empty intermediate
tables, or release physical data pages. A separate unmap backend must clear
PTEs and perform the correct local/remote TLB policy before this bookkeeping
record can be removed. Sealing does not load CR3 or perform a flush. PCID 0 is
the only supported identity in this milestone. SMP use is not supported until
the address-space, allocator, and page-table writers share a fully specified
cross-CPU locking and TLB-shootdown protocol.

The new 23-case Python suite is a reference model and does not execute NASM.
Native assembly/link validation and QEMU/OVMF boot testing remain outstanding.
No active firmware page tables are changed by this module, and it is not called
by the boot path.

## Milestone 27 — one-page inactive address-space unmap and table reclamation

**Source integrated:** yes
**Python reference tests:** passed (27 cases)
**Source/ABI/build-script checks:** passed (`make check`)
**Assembled:** not yet — NASM is unavailable
**Boot-tested in a VM:** not yet — QEMU/OVMF are unavailable
**Tested on target hardware:** not yet

### Implemented in source

1. Added `PAGING_SPACE_UNMAP_CONTEXT` and `paging_space_unmap_page` for one
   exact 4-KiB virtual page inside an existing mapping-ledger record.
2. The backend requires an inactive, unsealed, never-activated exclusive root,
   disabled interrupts, and the same shared address-space serialization lock.
   It rejects global leaves, huge pages, stale generations, wrong owners, and
   mismatched effective permissions.
3. It captures and independently verifies writable aliases for each table
   page, validates the root-to-leaf link path, and precomputes which intermediate
   tables will be empty after the target leaf is cleared.
4. It clears the leaf PTE, unlinks only fully empty child tables, and preserves
   the root. It then trims, removes, or splits the corresponding mapping-ledger
   record and increments the address-space generation. The interior split shifts
   the tail backward from its final qword to avoid overwriting adjacent records.
5. Immediately before mutation, the table resolver and writable-alias resolver
   are called again; aliases must match the captured pages exactly. Alias
   callbacks are required to return permanent kernel direct-map aliases, not
   transient mapping windows. Caller-saved registers are reloaded after
   callbacks. Detached exclusive page-table pages
   are released from leaf toward root. Failed releases remain owned leaks
   reported via `leaked_count`. The mapped
   data page is never released by this routine; the caller retains ownership.
6. Because only never-activated roots are accepted and global leaves are
   rejected, no target TLB entry can exist. No TLB invalidation or CR3 change is
   performed; the future PCID-0 activation flush requirement remains set.
7. At M27 the module was linked but not called during startup. M173 later
   exercises it during the disjoint inactive-root mapping/unmapping smoke; it
   remains BSP-only and requires trusted exclusive-owner, writable-alias, and
   release callbacks.

The reference model does not execute NASM. Native assembly/link validation and
QEMU/OVMF/physical hardware testing remain outstanding. Do not use this source
on the target PC yet.


## Milestone 28 — allocator-RAM direct-map layout planning

**Source integrated:** yes
**Python reference tests:** passed
**Source/ABI/build-script checks:** passed (`make check`)
**Assembled:** not yet — NASM is unavailable
**Boot-tested in a VM:** not yet — QEMU/OVMF are unavailable
**Tested on target hardware:** not yet

### Implemented in source

1. Added `MEMORY_RANGE_FLAG_MAP_INELIGIBLE`. Conventional descriptors are
   withheld from the allocator when they do not advertise WB capability or
   carry read-/write-protection, read-only, persistent, specific-purpose,
   CPU-crypto, hot-pluggable, or ISA-specific attributes. The usable planner
   excludes these records, so allocated pages belong to the future normal-RAM
   direct-map candidate set.
2. Added `DIRECT_MAP_INFO` and `DIRECT_MAP_RANGE`, plus
   `direct_map_plan_build`. It validates four-/five-level mode consistency,
   physical-address and canonical-window bounds, range alignment/order,
   aggregate totals, output capacity, and metadata-array non-aliasing before
   publishing a `VALID | PLAN_ONLY` layout.
3. Added `direct_map_plan_address`, which revalidates the complete extent
   ledger and returns a prospective high-half virtual address only when the
   complete requested byte interval lies inside one range. Physical holes and
   cross-range requests fail.
4. Integrated the planner after usable-range planning and before allocator
   initialization. Failure is diagnostic and does not prevent the existing
   boot sequence from continuing.
5. Final source review found that the cache-attribute filter reused `RAX`, which
   initially held EFI `PhysicalStart`. The inventory now preserves the physical
   base in a separate register before filtering and stores that preserved value.
   A source-structure regression check and explicit descriptor-base reference
   vectors cover the correction.

At Milestone 28 this was a layout-planning-only stage: the planner and
translator did not dereference physical memory, write PTEs, configure cache
state, invalidate TLB entries, or register page-access windows. M174 later
added and integrated `direct_map_install`, which establishes and independently
verifies the allocator-RAM leaves only in a private inactive root. M175 then
builds the boot-continuity map in that same root and records the candidate
build seal. The prospective `DIRECT_MAP_INFO` layout remains `PLAN_ONLY`;
the separate `DIRECT_MAP_INSTALL_INFO` record describes the installed inactive
subtree. The candidate root is still not activation-ready.

`tools/test_direct_map.py` covers four-/five-level bases, physical-width and
canonical bounds, lookup across ranges and holes, empty plans, aggregate and
capacity checks, overflow, and corrupted-ledger rejection. The memory-planner
reference model also tests cache-ineligible conventional descriptors. These
models do not execute NASM. Native assembly/link validation and QEMU/OVMF/target
hardware testing remain outstanding.


## Current milestone — 2-MiB leaf mapping support (Milestone 30)

**Source integrated:** yes
**Python reference tests:** passing (`make check`)
**Assembly source and ABI checks:** passing (`make check`)
**Assembled and linked:** not yet — NASM is unavailable
**Boot-tested in a VM:** not yet — QEMU/OVMF are unavailable
**Tested on target hardware:** not yet

### Implemented in source

1. Added `PAGING_MAP_FLAG_LARGE_2M` and a generic `paging_plan_map` entry point
   while retaining `paging_plan_map_4k` as a compatibility alias.
2. The preflight validates 2-MiB virtual/physical alignment, constructs a PDE
   leaf with PS set, checks ancestor permissions, and rejects present mappings,
   existing PT subtrees that would require demotion, and 1-GiB huge ancestors.
3. Generalized `paging_commit_map_full` (legacy alias
   `paging_commit_map_4k_full`) to allocate only the intermediate tables needed
   to reach the requested leaf level. A 2-MiB map with an existing PD commits
   directly into that PD with zero table allocations.
4. Retained the 4-KiB mapping path and explicitly prevented the 4-KiB-only
   address-space ledger/unmap backend from accepting the large-page flag.
5. Added reference tests for existing-PD zero-allocation commits, missing-PD
   allocation, four-/five-level table depths, alignment, conflict, and huge-page
   rejection.

### Runtime boundary

At M30 the new 2-MiB leaf path was not yet called during startup. M174 now
exercises it for aligned interiors of the allocator-RAM direct map in the
private inactive root. It still operates only on exclusive, kernel-owned
inactive roots and performs no CR3 activation or TLB operation. The
target-validator callback must prove ownership and effective cache eligibility
of the complete 2-MiB physical extent. The physical-address-space ledger and
unmap path remain 4-KiB-only. M174's native/OVMF validation is recorded in the
current snapshot above; physical-hardware testing remains outstanding.


## Original direct-map installer implementation — Milestone 31 (startup integration added by M174)

**Source integrated:** yes
**Python reference tests:** passing (`make check`)
**Source/ABI/build integration checks:** passing (`make check`)
**Assembled and linked:** not yet — NASM is unavailable
**Boot-tested in a VM:** not yet — QEMU/OVMF are unavailable
**Tested on target hardware:** not yet

### Implemented in source

1. Added `DIRECT_MAP_INSTALL_CONTEXT` and `DIRECT_MAP_INSTALL_INFO`, plus
   `direct_map_install_estimate`, `direct_map_install_preflight`, and
   `direct_map_install`.
2. The estimator splits each sorted allocator-RAM extent into 4-KiB boundary
   leaves and an aligned 2-MiB interior. It counts unique PD, PDPT, optional
   PML4, and boundary PT pages for an initially empty target hierarchy.
3. Preflight proves the cache-WB marker, paging-level/VA/PA agreement,
   exclusive ownership of the inactive root, allocator page/owner-slot budget,
   metadata non-aliasing, interrupt state, serialization lock, and active
   architectural snapshot.
4. The installer commits each leaf through the existing full paging commit
   backend, then independently walks the target root and checks the exact
   physical base, page size, effective supervisor/RW/NX permissions, PAT index
   zero, and Global=0.
5. A post-commit verification failure is counted as a partial installation.
   A partial root is never activation-eligible and must be destroyed as a whole.
   The prospective direct-map ledger remains `PLAN_ONLY` even after a successful
   inactive build.
6. Added source checks and a 19-vector reference model, including 16-GiB
   sizing and the 1-GiB, 512-GiB, and 256-TiB table-bucket boundaries.

### Runtime boundary

M31 originally left this installer disconnected from startup. M174
supersedes that boundary: startup now invokes it after the M173 inactive-root
mapping/unmapping smoke, configures allocator-backed table callbacks, and
independently verifies each committed leaf in the private inactive root.
After every attempt, startup rebases the active-root page-access registry for
the inactive root, retained smoke data pages, and all still-owned table pages.
The installer still does not activate the root, install global mappings in the
active root, change CR3, or invalidate TLBs. The direct-map leaves are not
registered in the per-root mapping ledger or active-root page-access registry,
so the built root is not activation-ready.

The M174 implementation passed PR run #48921362494 and push run #48921359646,
including NASM assembly/link, OVMF/QEMU boot with the direct-map and
page-access-registry marker, and NMI, machine-check, and double-fault/IST1
delivery. It was merged to `main` at
`4354886e976cd8b840749ed6ae3f01c9ec244045`. Physical-hardware testing and
future address-space activation remain outstanding.

## Milestone 34 — original ordered inactive address-space construction (startup integration completed by M175)

**Original source integration:** yes
**M34-era reference/source checks:** passing
**Native assembly/link and QEMU/OVMF:** subsequently verified by M175 CI
**Physical hardware:** not tested

### Implemented

1. Added `address_space_build_inactive`, an orchestration entry point that
   requires the direct-map installer and boot-continuity installer to reference
   the exact same `PAGING_INFO` and root physical address.
2. Runs allocator-RAM direct-map construction first. It checks the install
   record reports `VALID | BUILT_INACTIVE` for the expected root before
   proceeding to boot-continuity mappings.
3. Runs boot-continuity mapping construction second and checks its final
   install record reports the same complete inactive-root state.
4. Publishes separate direct-map and boot-map completion bits and preserves
   stage-specific error codes. A failure after the first stage is reported as
   a partial overall build; the target must remain inactive and be destroyed
   as a whole, not resumed or activated.
5. The orchestrator does not write CR3, alter paging controls, issue INVLPG,
   or perform TLB operations. Added ABI definitions, build/link integration,
   and 12 structural checks.

At M34 this routine was not yet called by startup and its NASM/OVMF path
had not been validated. M175 now invokes the builder during startup; the M175
PR and push workflows passed native assembly/link, QEMU/OVMF build/seal, and
fault-injection gates. The candidate remains inactive and is not activation-
ready; physical-hardware testing is still outstanding.


## Milestone 35 — inactive address-space accounting seal (native/startup integration completed by M175)

**Original source integration:** yes
**M35-era reference/source checks:** passing
**Native assembly/link and QEMU/OVMF:** verified by M175 PR/push CI
**Physical hardware:** not tested

### Implemented

1. Added `address_space_build_seal`, a separate finalization gate after the
   ordered direct-map and boot-continuity installers complete.
2. Requires the orchestration record to show exactly `VALID | STARTED |
   DIRECT_OK | BOOT_OK`, with no failure or pre-existing seal bit.
3. Rechecks both installer records: exact `VALID | BUILT_INACTIVE` state, no
   stage error, zero reserved fields, expected leaf/page counts equal committed
   counts, and nonzero committed byte totals.
4. Requires both installers to reference the exact same `PAGING_INFO`, and
   verifies the common root against both installer records and the orchestration
   record.
5. Checks allocator generation is valid and monotonic across the two build
   stages, then records the final generation and sets `SEALED`.
6. This is an accounting/finalization seal, not a hardware activation permit.
   It does not re-walk mappings, change CR3, alter control registers, issue
   INVLPG, or perform TLB operations. Existing leaf-by-leaf verification stays
   the responsibility of the installers.

At the M35 implementation stage this routine had only source-structure
and Python reference coverage. M175 later integrated it into startup and
validated the combined direct-map/boot-map installer accounting, translation
re-walk, and build-seal path with native assembly/link and OVMF/QEMU. The
candidate root remains inactive and not activation-ready; physical-hardware
testing is still outstanding.


## Milestone 36 — Verified mapping-ledger integration

The ordered inactive address-space builder now registers each boot-continuity
identity extent with the existing `paging_space_register_verified` API after
both mapping installers succeed. Large extents are split to the ledger's
65,536-page record limit. Each record is independently checked by the
paging-space subsystem against target-root translations and the configured
owner validator. The ledger records permissions/ownership lifecycle metadata;
cache-type policy remains validated by the boot-map and cache-policy installers.
The build context now carries `PAGING_SPACE_INFO` and `PAGING_SPACE_CONTEXT`
pointers, and the final build seal requires successful boot-map ledger
registration plus a matching ledger root and a nonempty ledger.

The generic lifecycle ledger currently accepts 4-KiB leaves only. The direct
map deliberately uses verified 2-MiB leaves where alignment permits, so it is
not inserted into that ledger. Instead, its dedicated installer record remains
the source of truth for expected/committed 4-KiB and 2-MiB leaf counts, bytes,
root identity, and allocator generation; the final seal checks those fields.

Boot-map registration is not transactional across multiple extents. If a
later extent fails, the inactive root and its partially populated ledger must
both be discarded and initialized again; callers must not attempt to activate
or resume that build. At M36 this builder was not yet called by startup. M175
supersedes that integration boundary: startup now invokes the ordered builder,
registers each planned continuity extent, verifies the resulting mappings, and
publishes the build seal. No CR3 activation or TLB operation is added.


## Milestone 37 — mapping permission and cache-selector re-verification

**Original source integration:** yes
**M37-era source/reference checks:** passing
**Native assembly/link and QEMU/OVMF:** verified by M175 PR/push CI
**Physical hardware:** not tested

### Implemented

1. Added `address_space_build_verify_boot_mappings`, a final read-only walk of
   every 4-KiB boot-continuity identity page using the target root and the
   configured trusted page-table resolver.
2. Confirms each translation resolves to the planned physical page, the leaf
   is present and supervisor-only, and effective writable/NX permissions match
   the plan (including executable kernel text and read-only header/rodata/boot
   metadata).
3. Confirms hardware PWT/PCD bits match the planned cache selector and rejects
   unexpected 4-KiB PAT or Global bits. This checks framebuffer UC selector
   intent (PWT+PCD) as well as normal WB selector zero; effective PAT/MTRR
   semantics remain the responsibility of the cache-policy capture/proof.
4. `address_space_build_seal` now performs this pass before setting the build
   seal. A failed walk or attribute mismatch leaves the address space unsealed.
5. Direct-map leaves remain verified by `direct_map_install`, which independently
   walks every committed 4-KiB/2-MiB leaf and checks writable/NX and cache bits;
   the final seal also checks exact expected/committed leaf counts and bytes.

This verification is source-integrated but not yet assembled or executed. The
trusted resolver must remain stable and capable of reading the target's table
pages for the duration of the pass. The routine does not change CR3, CR0, CR4,
EFER, PAT/MTRRs, or TLB state. NASM is unavailable; QEMU/OVMF and physical
hardware validation remain outstanding. Do not install this source on the target
PC yet.


## Milestone 38 — activation-readiness assessment

**Source integrated:** yes
**Reference/source-structure checks:** passing (`make check`)
**NASM assembly and link:** blocked; NASM is unavailable
**QEMU/OVMF boot:** blocked; QEMU and OVMF firmware are unavailable
**Physical hardware:** not tested

### Implemented

1. Added `address_space_build_prepare_activation`, which consolidates the
   inactive-root readiness checks and publishes a structured report.
2. Rechecks the mapping ledger, target root, page-table ownership, boot-map
   mapping walk, and allocator generation at the readiness boundary.
3. Requires the candidate root to remain inactive and PCID 0, and retains the
   required future TLB-flush policy.
4. Rejects allocator-generation changes after mapping construction and refuses
   readiness when any mapping or ownership revalidation fails.
5. Does not write CR3, alter CR0/CR4/EFER, issue INVLPG, or perform a TLB flush.
   The routine remains disconnected from startup.

These checks are structural/reference-model validation only. They do not execute
the NASM implementation.

## Milestone 39 — native-build manifest and environment preflight

**Source integrated:** yes
**Build-manifest checks:** passing
**Environment-report tests:** passing
**Native assembly and link:** blocked; NASM is unavailable
**QEMU/OVMF boot:** blocked; QEMU and OVMF firmware are unavailable
**Physical hardware:** not tested

### Implemented

1. Added `tools/check_build_manifest.py`. It parses the NASM and linker command
   lines, verifies each referenced assembly source exists, and requires every
   assembled object to be linked exactly once with no missing or extra object.
2. Verifies the UEFI and kernel link steps, linker script, expected boot artifact
   names, and post-link artifact verifier are present.
3. Added `tools/check_environment.py` and the `make doctor` target. The report
   distinguishes native-build readiness from virtual-boot readiness and checks
   NASM, `lld-link`, `ld.lld`, Python, QEMU, and the configured OVMF files.
4. Added regression tests for missing sources, unlinked objects, unproduced
   linker inputs, complete manifests, missing NASM, and missing OVMF firmware.
5. `build.sh` now runs the build-manifest and source checks before stopping on a
   missing native tool, so direct invocation still gives useful diagnostics.

The manifest audit does not assemble code. In this environment `nasm` is
missing, and QEMU/OVMF are not installed or configured. `make doctor` reports
those blockers. `make check` passing is not evidence of a native build or boot.


## Milestone 40 — toolchain and OVMF preflight hardening

**Environment checks:** passing
**Native assembly and link:** blocked; NASM is unavailable and Debian package
repository access timed out
**QEMU/OVMF boot:** blocked; QEMU and OVMF are unavailable
**Physical hardware:** not tested

### Implemented

1. Expanded `tools/check_environment.py` to report the Debian package name for
   every missing prerequisite and print one reproducible package-install
   command for the complete native-build/VM toolchain.
2. Added automatic discovery of common Debian/Ubuntu OVMF CODE and VARS paths.
   Explicit `OVMF_CODE` or `OVMF_VARS` values take precedence; an explicitly
   invalid value is reported rather than silently replaced.
3. Added `make preflight`, which returns a nonzero status when native build
   prerequisites are missing. `build.sh` also runs this strict preflight before
   deleting or recreating the build directory.
4. Updated the QEMU launcher to discover standard OVMF paths when environment
   variables are unset, keeping its explicit-path behavior deterministic.
5. Added regression coverage for standard-path discovery, invalid explicit
   paths, and package hints in addition to the existing toolchain checks.

`make check` exercises reference models and source/build-manifest checks; it
still does not assemble NASM source. `apt-get update` timed out while reaching
the configured Debian mirrors during this milestone, so NASM, QEMU, and OVMF
could not be installed. The build and VM boot remain unverified.


## Milestone 48 — Assembly ABI and linkage audit

- Fixed the System V AMD64 call-site alignment in `aml_parse_namestring`;
  `lea`-based return cleanup preserves its CF success/error contract.
- Added the `tools/check_abi.py` linker-symbol and call-frame audit, with five
  regression tests; integrated both into `make check`.
- Static audit result: 60 exported symbols, all assembly `EXTERN` references
  resolved, and 49 call-entry stack checks passed.
- Full host-side `make check` passes. Native NASM assembly/link and real
  QEMU/OVMF boot remain unverified because the required tools are unavailable.


## Milestone 58 — transactional native build output

`build.sh` now builds under a unique staging directory protected by a
project-local lock. It retains the previous `build/` directory until all
assembly, link, relocation, and artifact-verification steps succeed, then
promotes the verified staging directory. Failed staging runs are cleaned up;
symlink/non-directory output paths and concurrent build attempts are rejected.
The artifact verifier accepts an explicit `--build-dir` so it can validate the
staging tree before promotion. Eight fake-tool regression tests cover assembly,
relocation-audit, verifier, and promotion failure preservation; successful
replacement; path rejection; and build/clean locking. The promotion-failure
case specifically confirms the old output is restored when a staging-directory
rename fails after the previous output has been moved aside.

This strengthens build-output safety; it does not constitute native build
validation. NASM remains unavailable here, and no UEFI/kernel objects or
firmware boot are claimed. The `make native-build` probe stopped safely at the
missing-NASM preflight and preserved an existing build-directory sentinel.

The QEMU boot harness also creates a private process group on POSIX systems and
terminates the complete group on readiness, fatal output, early exit, or
timeout. This prevents helper processes launched by the QEMU wrapper from
surviving the test. A process-group regression test covers cleanup. Build-
transaction tests are exposed as a separate bounded `make
check-build-transaction` target and are included as a separate hosted-CI step.
All five host-check groups pass when run individually; a combined `make check`
attempt exceeded the available command window during the transaction suite.


## Milestone 59 — UEFI handoff contract

Added a source audit and regression tests for the bounded `GetMemoryMap` /
`ExitBootServices` retry sequence and firmware-free kernel transfer. The audit
checks the map key, fifth-argument stack slot, bounded retry, failure halt, and
RDI/RAX entry convention. This is static validation only; the native loader
has not yet been assembled or booted.


## Milestone 60 — PCIe ECAM allocation metadata

The kernel now parses the ACPI MCFG table into a bounded list of up to 32
PCIe ECAM allocation windows. The parser checks table signature/length/checksum,
reserved fields, 1 MiB base alignment, bus ordering, range arithmetic, and
physical or same-segment bus-range overlap. It records partial/truncated state
instead of silently accepting invalid entries. This gives later PCIe work a
validated description of firmware-assigned ECAM windows.

This does **not** enable PCIe configuration access: no ECAM region is mapped
or dereferenced, and the existing legacy PCI CF8/CFC scan remains read-only.
The new NASM source is integrated into the build manifest and both kernel link
commands, but could not be assembled in the current environment. The MCFG
reference model and source-contract tests passed; native assembly/link, QEMU /
OVMF boot, and hardware validation remain outstanding. No USB or SSD was
accessed, and startup does not activate a new CR3/address space.


## Milestone 63 — PCIe ECAM UC aperture-policy preflight

Added `cache_policy_range_is_uc`, a read-only verifier for a complete,
page-aligned physical interval. It requires a valid cache-policy snapshot,
unchanged live CR0 paging/cache-mode bits, PAT[0]=WB consistency, PAT[3]=UC,
and an interval inside the captured physical-address width. Added
`pcie_ecam_validate_uc_aperture`, which binds one retained MCFG allocation to
the CPU `MAXPHYADDR` and that UC proof, validating the inventory bounds,
allocation index, base alignment, bus range, reserved field, and complete
physical aperture. The source/object is included in both kernel link commands.

The existing paging planner's PWT=1/PCD=1/PAT=0 selection maps to PAT index 3
for both 4-KiB and 2-MiB leaves. No mapper or startup path calls the new
preflight. It does not reserve resources, install page tables, verify a
completed mapping, dereference ECAM, or access PCI configuration space.
Explicit device-resource ownership (including prevention of conflicting WB
aliases), inactive-root installation, independent translation/cache
verification, and native/VM validation remain future gates.


## Milestone 83 — AP mapping transaction orchestration model

Extended `tools/test_ap_trampoline_resource_map.py` with a transaction-level
reference orchestrator. It preflights journal identity, canonical virtual
ranges, physical alignment/bounds, virtual non-overlap, and live ledger
capacity; then models pagewise PTE commit followed immediately by per-page
ledger registration. It covers uncertain post-commit verification, pending
ledger-only recovery, resume without replaying completed pages, pre-existing
mapping rejection, reverse-order rollback, and rollback failure retention.

The focused AP resource-map suite now has 68 passing tests. `make check-memory`
and `make check-audit` pass. This milestone does not add NASM runtime mapping
or recovery entry points, does not perform native assembly/link, and does not
enable AP startup, INIT/SIPI, CR3 activation, TLB invalidation, or multicore
execution. NASM, QEMU, and OVMF remain unavailable in the validation
environment.

## Milestone 84 — AP mapping adapter callback ABI

Defined a separate 40-byte `AP_TRAMPOLINE_MAP_ADAPTER_CONTEXT` ABI for the
NASM AP resource mapper. The contract separates one-page inactive-root mapping
from immediate one-page lifecycle-ledger publication, exposes independent
verification for uncertain post-commit outcomes, and carries the existing
unmap context for owned-page rollback. Callback results distinguish definite
commit, uncertain commit, failure, and pre-existing translation; the latter is
explicitly rejected for AP-owned resources because the ledger cannot represent
borrowed mappings. Added five ABI/source-contract tests; the focused AP
resource-map suite now has 73 tests.

This is callback-contract groundwork, not the runtime mapper: no NASM mapping
loop, callback invocation, immediate ledger integration, or runtime recovery
entry points have been added. AP startup, INIT/SIPI, CR3 activation, TLB
invalidation, and multicore execution remain disabled. Native assembly/link and
firmware/hardware validation remain unavailable because NASM, QEMU, and OVMF
are not installed in the environment.


## Milestone 85 — AP resource mapping adapter

Implemented `ap_trampoline_resources_map` and its one-page lifecycle-ledger
publisher. The mapper checks the request's root physical address against both
`PAGING_SPACE_INFO` and the target `PAGING_INFO`, verifies an inactive/unsealed
address space and a well-formed existing ledger, and rejects aliasing among
the transaction, resource record, request, address-space controls, adapter and
unmap contexts, target/active paging-info records, and ledger backing storage.
It validates the resource/request generation, page counts, extents, canonical
virtual endpoints, physical width, and stack/local non-overlap. Configured
ledger capacity and present occupancy are preflighted before the first page
commit.

The map callback must commit one absent 4-KiB page with supervisor, writable,
NX, effectively write-back permissions using the caller's controlled paging
backend. The adapter immediately registers that page with its exact AP owner
tag. A later map failure or pre-existing destination removes only the pages
created by this transaction, in reverse extent/page order. A ledger error or
uncertain mapping result is retained for dedicated recovery rather than
replayed.

The AP mapping reference/source-contract suite passes 86 tests, including
runtime-adapter checks for independent post-commit verification. `make
check-memory` and `make check-audit` pass.
Native assembly and kernel linking are not claimed: NASM is unavailable. QEMU
and OVMF are unavailable, so no firmware boot or hardware test is claimed.
The callback implementation is supplied by the caller; this module does not
provide the concrete mapping callback, runtime recovery entry points, writable
WB alias initialization, or guard pages. AP startup, INIT/SIPI delivery, CR3
activation, TLB invalidation, and multicore execution remain disabled.


## M191 startup resource reservation

BSP startup now retains the first enabled non-BSP processor's AP execution
resources through ap_trampoline_resources_allocate: a four-page stack and
a one-page backing extent for a 128-byte CPU-local object. The startup path
checks the allocator generation and both exact owner-ledger rows before
continuing, and performs the allocation before page_access_init snapshots
the allocator epoch. This is physical ownership only; mapping, zeroing,
mailbox preparation, SIPI delivery, AP entry execution, and online admission
remain outstanding.


## M192 AP startup resource mapping and initialization

The startup path now connects ap_trampoline_resources_map and
ap_trampoline_resources_initialize to inactive kernel-root construction.
It maps four AP stack pages and one CPU-local page at dedicated high virtual
addresses. Startup selects the CPU-local VA from a bounded 1-MiB high-half
window after checking the target PTE, guard registry, and lifecycle ledger.
It reserves the immediately preceding stack guard, verifies each target-root
translation through a separate page-table walk, and publishes one verified
owner-tagged lifecycle row per page. The callback uses the
controlled paging planner/full commit backend and rejects pre-existing
mappings.

After page-table allocation, startup rebuilds the verified page-access registry
at the current allocator epoch. Initialization verifies writable supervisor
NX effective-WB aliases in the active UEFI root, registers them, and zeroes
both complete extents. The initializer's allocator-generation check now
permits monotonic generation advancement while retaining exact owner-ledger
checks.

The target root remains inactive during this work. AP entry binding, mailbox
preparation, SIPI launch, AP entry execution, and online admission remain
outstanding. M192 native/QEMU validation is pending the PR workflow.
