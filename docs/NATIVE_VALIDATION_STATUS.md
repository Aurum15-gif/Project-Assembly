> **Historical archive:** This document contains older native-build and validation records and is not the current validation status. For current implementation order and stage completion criteria, read [ROADMAP.md](../ROADMAP.md). Validation for a specific change must be reported from checks actually run for that change. The historical records below are retained for reference.

# Historical native validation archive

## Last recorded validation — M189 bounded AP INIT transport

Startup now selects the first enabled non-BSP MADT processor, prepares the
validated INIT/SIPI command template, and sends INIT assert/deassert through
the bounded xAPIC or x2APIC ICR transport. ICR delivery polling is finite;
the required 10-ms INIT delays use bounded PIT channel-2 polling. The QEMU boot
gate requires the target APIC ID serial marker and verifies that the online
CPU count remains one. The AP is left waiting for SIPI; no SIPI, trampoline
execution, AP admission, or remote TLB shootdown is included.

Native self-hosted validation is pending. Physical-hardware qualification has
not been performed.

## Milestone 188 — bounded BSP TLB IPI transport

The BSP's fixed TLB-vector transport and real self-IPI smoke passed native
validation run #49219993115. All required source/ABI/build-manifest audits,
host regression groups, native assembly/link, normal QEMU/OVMF boot, NMI,
machine-check, double-fault/IST1 delivery, artifact collection, and final
outcome enforcement passed. APs remain offline.

## Milestone 176 — startup activation-readiness gate

Startup now calls `address_space_build_prepare_activation` after the M175
inactive-root address-space build and `address_space_build_seal`. The call
captures a fresh BSP transition snapshot, runs the generation-sealed aggregate
precondition audit (including descriptor/IST and exception-delivery mappings),
seals the paging-space lifecycle metadata, and publishes an
`ADDRESS_SPACE_ACTIVATION_REPORT`. Startup then independently validates the
report's exact flags, error state, candidate root, address-space/allocator/
activation generations, and required PCID-0 flushing CR3 policy. Any mismatch
emits failure diagnostics and halts. The success marker is emitted only after
the report and sealed ledger agree.

Supporting corrections:
- The private GDT switch clears inherited FS/GS selectors. The kernel does not
  use FS/GS for bootstrap addressing; live segment bases remain separately
  captured from their MSRs.
- The BSP and AP-trampoline code/data GDT entries pre-set the accessed bit so
  selector loads do not modify the descriptor image behind the verifier.
- The transition range helper reloads `PAGING_RESULT.effective_flags` after
  leaf-size inspection before checking writable/NX permissions.

GitHub Actions run #1096 (run ID `48997775468`) passed the complete required
workflow on commit `c96886836922f4a317d43e54ca0eb538d0ee32ec`, including
source/ABI audits, all host regression groups, NASM assembly/link, OVMF/QEMU
boot through the M176 readiness success marker, NMI/vector-2,
machine-check/vector-18, double-fault/vector-8 via IST1, artifact collection,
and final outcome enforcement.

Validation boundary: this is a software readiness proof, not an activation.
The candidate root remains inactive; startup does not call
`paging_space_activate`, switch CR3, or invalidate TLB entries. PCID 0 requires
a future flushing CR3 load. AP startup, SMP-safe transition, and physical-
hardware qualification remain outstanding.


## Milestone 169 — first verified mapping in an inactive root

Added a bounded BSP startup smoke after the M168 empty-root bootstrap. The
smoke allocates one PAGE_OWNER_GENERIC RAM page, plans a 4-KiB mapping in
the inactive root, and calls paging_commit_map_full with allocator-backed
intermediate-table callbacks. Every new page-table page is exclusively owned,
has a separately walked active writable WB alias, and is zeroed before any
parent link is published. The backend revalidates the plan, active paging
snapshot, ownership, aliases, zero link slots, and MMIO/cache policy before
the infallible aligned-store commit point.

After commit, paging_space_register_verified independently validates the
target leaf and inserts one mapping-ledger row. Startup performs another
target-root walk and refreshes PAGE_ACCESS_INFO to the final allocator
generation, re-registering the root, data page, and child tables after fresh
active identity-alias and WB checks.

Validation boundary:
- One 4-KiB supervisor-RW/NX mapping is installed; the root remains inactive
  and is explicitly not activation-ready.
- No kernel/boot/direct-map population, full address-space build/seal,
  complete post-registration alias-guard scan, CR3/TLB transition, AP mapping,
  INIT/SIPI, or AP execution is included.
- If the commit backend fails before publication, its own reverse-order
  rollback keeps the root unchanged. If a later ledger or verification step
  fails after publication, reachable pages are retained and never freed.
Hosted validation:
- GitHub Actions run ID 48910255513 passed on commit
  `f5c193159226da707fef4d788f03a29bc25bff79`.
- Source/ABI/build-manifest audits, boot/artifact regression tests,
  transactional build tests, ACPI/PCIe/AML/UEFI inventory tests, and allocator,
  paging, and address-space reference tests passed.
- Native NASM assembly/link and OVMF/QEMU boot passed. The ordered serial
  milestone includes the first-mapping success marker and the kernel reached
  its ready state.
- NMI/vector-2, machine-check/vector-18, and double-fault/vector-8 via IST1
  delivery passed. Final CI outcome enforcement passed.



---


## Milestone 168 — allocator-owned empty inactive root

Added `page_allocator_inactive_root_smoke` to the BSP startup path. It
allocates one page-table-owned physical page, verifies its identity alias via
the active firmware root, checks supervisor read/write permission and PAT
selector zero, and validates effective WB memory type. It initializes the
page-access registry at the new allocator generation, registers that verified
alias, zeroes the root through `page_access_zero_owned`, and confirms all 512
root entries are zero.

The smoke builds a distinct target `PAGING_INFO` for the new root, clears the
firmware-inherited UEFI provenance bit, registers an inactive descriptor into
the sealed root inventory with allocator-backed table-owner validation, and
initializes the root's empty `PAGING_SPACE_INFO` ledger. The root remains
allocated, registered, unsealed, never activated, and empty. This does not
complete a bootable kernel address-space build, run a full post-registration
alias scan, or permit AP mapping/activation.

Hosted validation:
- GitHub Actions run ID 48907925914 passed on the default branch at the M168
  head `5e4d2701d865c80a36d9fc2735aba29c512f6229`.
- Source/ABI audits, all host-validation groups, transactional build tests,
  firmware inventory tests, and allocator/paging/address-space reference tests
  passed.
- Native NASM assembly/link and OVMF/QEMU boot passed. The serial artifact
  contains the M168 inactive-root success marker before the kernel idle-loop
  marker; the validation report records native build and virtual boot as true.
- NMI/vector-2, machine-check/vector-18, and double-fault/vector-8 via IST1
  delivery passed. Final CI outcome enforcement passed.

Validation boundary:
- This constructs one empty root page and its empty address-space ledger only.
  It does not allocate child tables, install kernel/boot/direct-map leaves,
  complete `address_space_build_inactive` or its seal, or conduct an
  additional full alias-guard scan after root registration.
- The root is not activation-ready and is not an AP mapping destination.
  CR3/TLB transitions, AP startup, INIT/SIPI, SMP execution, and
  physical-hardware validation remain outstanding.

---

## Milestone 167 — inactive address-space active-root rejection

Added one bounded startup probe of the actual paging_space_init entry point.
The probe clones the active PAGING_INFO into a distinct target metadata record
but retains the same root physical address. It initializes a caller-owned
address-space context and seeds the mapping row with sentinels. The routine
must return PAGING_SPACE_ERROR_ACTIVE_ROOT, leave PAGING_SPACE_INFO invalid
with the exact last_error code, and leave all mapping-row fields unchanged.

This exact active-root result proves rejection occurs before the global
mutation lock is acquired and before mapping storage is cleared. The source
audit allows only this one paging_space_init call and checks its target/active
identity setup and postconditions. Other mutating address-space and AP mapping
APIs remain prohibited from startup.

Hosted validation:
- GitHub Actions run #630 (run ID 48905013014) passed on commit
  cea05364bc68b7a9d29bdda9f4685538d888483c.
- Source/ABI audits, boot regressions, transactional build checks, ACPI/PCIe/
  AML/UEFI checks, and allocator/paging/address-space reference tests passed.
- Native NASM assembly/link and OVMF/QEMU boot passed. The serial log confirms
  the active-CR3 rejection marker followed by the kernel idle-loop marker.
- NMI/vector-2, machine-check/vector-18, and double-fault/vector-8 via IST1
  delivery passed. Native build and virtual boot were recorded as true;
  final CI outcome enforcement passed.

Validation boundary:
- This is a negative active-root gate test. It does not create/register an
  inactive root, map AP pages, write page tables, seal an address space,
  switch CR3, or launch an AP.
- Successful private-root construction, AP resource mapping and mapping-ledger
  publication remain future work; physical-hardware validation is outstanding.

---

## Milestone 166 — live AP page-access zero gate

Extended ap_trampoline_resources_runtime_smoke to receive the actual
PAGE_ACCESS_INFO record and mapping-row storage. It bounds and checks those
buffers against the AP allocator/resource/request metadata and the current
call stack. After the BSP-side allocation of the one-page stack and two-page
offset-rounded CPU-local extent, it initializes an empty access registry at
the resulting allocator generation.

The smoke invokes page_access_zero_owned once for each exact AP owner extent.
Both calls must reject with PAGE_ACCESS_ERROR_NOT_MAPPED; the mapping count
must remain zero, and allocator generation/owner accounting must remain
unchanged. It then releases CPU-local followed by stack and reinitializes the
empty access registry at the final allocator generation. The ordinary startup
page_access_init runs afterward as the final startup registry initialization.

Hosted validation:
- GitHub Actions run #619 (run ID 48904078421) passed on commit
  99cfac6d1211669712c34adbd8941b9e1b3f8921.
- All five host-validation groups passed, including the source-contract checks
  for two NOT_MAPPED outcomes and exact stack-frame restoration.
- Native NASM assembly/link and OVMF/QEMU boot passed. The serial log confirms
  both the stack and CPU-local zero requests were rejected as unmapped, then
  the page-access registry and kernel idle-loop markers were reached.
- NMI/vector-2, machine-check/vector-18, and double-fault/vector-8 through
  IST1 delivery passed. Native build and virtual boot were recorded as true;
  final CI outcome enforcement passed.

Validation boundary:
- This executes the rejection-only path of page_access_zero_owned; it does
  not publish a verified access alias or perform a successful zero.
- The direct map remains planning-only. AP mapping, successful initialization,
  lifecycle dispatch, INIT/SIPI, AP-side execution, CR3 activation, SMP
  execution, and physical-hardware validation remain outstanding.

---

## Milestone 165 — live AP physical resource reservation smoke

Added `ap_trampoline_resources_runtime_smoke` to
`kernel/cpu/ap_trampoline_resources.asm`. It takes the shared BSP mutation
lock, rejects a noncanonical CPU-local VA without changing allocator state,
then calls the real `ap_trampoline_resources_allocate` routine with a
one-page stack and a 4-KiB CPU-local object beginning at VA offset `0x123`.
The expected CPU-local backing extent is two physical pages.

The smoke validates the READY resource record, exact generation and page
counter deltas, stack/local disjointness, and both dedicated owner-ledger rows.
It releases CPU-local then stack and verifies the original free/owned totals,
owner count, free-range count, and expected four-generation increment are
restored. A tracked release failure is retried only for the still-owned exact
extent; unresolved ownership remains marked ROLLBACK_REQUIRED.

Kernel startup invokes this smoke after the M164 allocator smoke and before
`page_access_init`. The normal QEMU startup progress gate now requires its
success marker. AP pages remain numeric-only reservations: no mapping,
initialization, AP launch, or CR3 activation occurs. The AP resource mapping,
binding, initialization, and lifecycle dispatcher are not runtime-tested by
this milestone.

Hosted validation:
- GitHub Actions run #605 (run ID 48903090439) passed on commit
  `94e7715dbf6bf253157e1cc8a2af9007b3b70e87`.
- All five host-validation groups passed, including the AP-resource smoke
  source-contract and startup-order tests.
- Native NASM assembly/link succeeded.
- OVMF/QEMU boot reached READY; the serial log contains the AP stack/CPU-local
  resource reservation smoke success marker before the idle-loop marker.
- Separate NMI/vector-2, machine-check/vector-18, and double-fault/vector-8
  through IST1 delivery tests passed. The validation report records native
  build and virtual boot as true; final outcome enforcement passed.

Validation boundary:
- This is BSP-side emulated resource-allocation validation, not physical
  hardware testing or SMP execution.
- AP mapping, binding, initialization, lifecycle dispatch, INIT/SIPI, AP-side
  execution, page-table activation, and multicore operation remain disabled.

---

## Milestone 164 — live physical-page allocator runtime smoke

Added `page_allocator_runtime_smoke` to the existing allocator assembly
module. The routine takes the shared global mutation lock with IF clear, tests
rejection of a non-power-of-two alignment request and output-slot preservation,
allocates two contiguous pages at 512-page alignment, checks the actual owner
record and accounting/generation deltas, rejects a wrong-owner release without
mutating the claim, releases the exact extent, and repeats allocation to
require the same first-fit base after coalescing. It returns a distinct stage
code on failure and makes a best-effort release of any still-owned test extent
before dropping the lock.

Kernel startup invokes the smoke only after paging-root/SMP coordinator setup,
and before `page_access_init` captures the allocator generation. The normal
QEMU boot harness requires the explicit smoke success marker. The new source
contracts cover startup ordering, lock use, the request/owner/release
transaction, and call-frame-relative helper accesses.

Hosted validation:
- GitHub Actions run #586 (run ID 48902002836) passed on commit
  `a06625a238b8d87006cee43343f9f571cbe4285c`.
- All five host-validation groups and native NASM assembly/link passed.
- Normal OVMF/QEMU boot reached READY with the required allocator smoke
  success marker.
- Separate QEMU NMI/vector-2, machine-check/vector-18, and double-fault/vector-8
  through IST1 delivery tests passed.
- The native-validation report recorded native build and virtual boot as true;
  final CI outcome enforcement passed.

Validation boundary:
- This is BSP-side QEMU/OVMF runtime validation, not physical-hardware testing
  or SMP allocation stress.
- The smoke does not dereference, zero, map, or inspect allocated physical
  pages. It does not change page tables, CR3, TLB state, descriptors, or
  interrupt state.

---

## Milestone 163 — boot-map range-capacity field-width correction

The M162 QEMU boot regression was traced to an oversized interval in the
initial `boot_map_plan_build` context preflight. In `BOOT_MAP_CONTEXT`,
`ranges_capacity` is a 32-bit field immediately followed by the 32-bit
`flags` field. The planner loaded the capacity with a 64-bit `mov rdx,`
instruction, accidentally including the flags word in the range count before
multiplying by `BOOT_MAP_RANGE_size`.

With a capacity of 520 and `BOOT_MAP_CONTEXT_VALID` set, that read produced
`0x0000000100000208` rather than 520. The resulting oversized half-open
output interval could overlap unrelated UEFI allocations depending on their
runtime placement. This accounts for the differing QEMU outcomes from two
runs of the same M162 commit: run #568 passed, while run #569 rejected the
planner context with error 2 at diagnostic stage 0.

The planner now loads the field into `EDX`, which zero-extends into `RDX`,
before calculating the byte extent. A source-contract regression test asserts
that the dword load is present and the qword load is absent.

Validation boundary:
- The M162 failure is confirmed by the archived serial log and the workflow
  diagnostic artifact. The native build, host-side tests, and startup path
  preceding the boot-map planner passed in run #569.
- Branch-head GitHub Actions run #573 (run ID 48901143365) passed on
  commit `2540e23822aebf938fc17f87bf8fca46599ced4e`. The native build and all
  five host-validation groups passed; normal OVMF/QEMU boot reached READY; the
  separate NMI, machine-check, and double-fault/IST1 delivery tests passed; and
  final outcome enforcement succeeded. The uploaded validation report records
  both native-build and virtual-boot verification as true.
- This establishes the corrected source's native assembly/link and QEMU/OVMF
  behavior for this run. It is not physical-hardware validation. No address-
  space activation, CR3 write, TLB change, AP startup, or multicore execution
  is introduced by this correction.

---

## Milestone 99 — independent native build attempt and final CI gate

- Hosted workflow steps that establish the toolchain, report environment
  readiness, and run each bounded host-test group use `continue-on-error` so
  one earlier failure does not suppress later independent checks or the native
  build attempt. The native-build step uses `if: ${{ !cancelled() }}` and
  records its original `outcome`; QEMU runs only when native build succeeds.
- The report collector and artifact upload remain `if: always()` and execute
  before the final enforcement step, preserving diagnostics on failure.
- Added `tools/check_ci_outcomes.py`, which requires successful bootstrap,
  doctor, all five host-validation groups, and native build. It additionally
  requires QEMU success after a successful build, while accepting a skipped
  QEMU step only when native build did not succeed. Missing, unknown, cancelled,
  failed, or unexpectedly skipped outcomes fail closed.
- Added eight outcome-aggregation tests and workflow source-contract tests
  covering independent execution, QEMU gating, and report/upload ordering.

Validation boundary:
- Local tests can verify workflow source contracts and the final outcome
  aggregator, but they cannot dispatch or observe a hosted GitHub Actions run.
- No hosted workflow run is claimed by this checkpoint. The environment
  currently has LLD and Python but lacks NASM, QEMU, and OVMF; native assembly,
  linking, relocation inspection, and actual virtual boot remain unverified.
- AP startup, INIT/SIPI delivery, CR3 activation, TLB invalidation, AP-side
  execution, and multicore operation remain disabled.

---

## Milestone 98 — always-run native validation report and artifact provenance

- Added `tools/native_validation_report.py`. The hosted workflow invokes it
  with `if: always()` after the native-build and QEMU gates, passing every
  preceding step outcome (bootstrap, doctor, five host groups, native build,
  and QEMU boot). It writes a JSON report and a Markdown summary, and appends
  the Markdown to GitHub Actions' job summary when that facility is present.
- The report records repository commit/branch, runner/workflow identifiers,
  tool availability and version strings, OVMF pair discovery, all workflow
  step outcomes, serial-log classification, and SHA-256/size metadata for the
  EFI loader, kernel image, AP trampoline image, both linker maps, relocation
  ELF, and QEMU logs. Missing and unreadable outputs are explicit states.
- Report hashing is constrained to files whose resolved paths remain below
  the selected build directory; symlinks that escape the build tree are
  rejected. The report never infers success from source tests alone: native
  build verification requires a successful native-build step and all six
  primary outputs, while virtual boot verification requires a successful
  QEMU step and the kernel-ready serial marker.
- CI artifact upload now includes the report, AP trampoline image, and both
  kernel maps in addition to the existing loader, kernel, relocation ELF, and
  QEMU logs. Upload still runs after failures.
- Added ten report-collector tests and expanded CI workflow tests to ten.
  Focused validation: report tests 10 PASS; workflow tests 10 PASS; test-group
  integrity 3 PASS; YAML parse, Python compilation, shell syntax, and
  `git diff --check`: PASS.

Host validation:
- `make check-audit`: PASS; 39 NASM source/object pairs, one standalone flat
  image, three linker invocations, 129 exported symbols, 107 call-entry stack
  checks, and 40 assembly files checked for local-label scope.
- `make check-build-transaction`: PASS (8 tests).
- `make check-firmware`: PASS.
- `make check-memory`: PASS.
- All 17 component suites in `make check-boot` passed when run; the aggregate
  `make check-boot` command exceeded its 180-second execution window while
  starting `test_bootloader_file_read.py`. That suite and the two remaining
  boot-loader/startup suites were then rerun separately and passed. No
  aggregate `make check-boot` pass is claimed.
- Local report dry run correctly recorded missing NASM/QEMU/OVMF, all expected
  outputs as missing, and native-build/virtual-boot verification as false.

Native validation boundary:
- `make doctor` reports NASM, QEMU, OVMF_CODE, and OVMF_VARS missing; LLD,
  `make`, and Python 3 are available. `make native-build` exits 2 at
  prerequisite preflight before creating build output, a lock, staging, or
  backup state. This runtime cannot reach Debian package mirrors, as already
  recorded in M96.
- No NASM assembly, native kernel link, emitted relocation audit, QEMU/OVMF
  boot, or physical-hardware validation was performed. The GitHub Actions
  workflow source is tested and YAML-parsed but was not executed on a hosted
  runner in this session.
- Kernel startup and AP startup remain unchanged; INIT/SIPI delivery, CR3
  activation, TLB invalidation, AP-side execution, and multicore operation
  remain disabled.

## Milestone 97 — CI uses the guarded native toolchain bootstrap

- Replaced the GitHub Actions workflow's direct `apt-get update` and
  `apt-get install` commands with
  `sudo env APT_ACQUIRE_TIMEOUT=30 tools/bootstrap_toolchain.sh --apply`.
  Hosted validation now exercises the same fail-closed package-index and
  candidate checks used by the documented local bootstrap path.
- Expanded the bootstrap's required package set to include `make` and
  `python3`, which the workflow needs to run the test/build commands and the
  bootstrap's final environment report. `lld` remains conditional on whether
  both `lld-link` and `ld.lld` are already present.
- Updated `make doctor` remediation output to recommend the guarded bootstrap
  rather than print a direct `apt-get install` command that bypasses it.
- Added regressions proving the workflow invokes the guarded bootstrap,
  contains no direct package-refresh/install bypass, installs the complete
  build/VM prerequisites, and that doctor recommends the same guarded path.

Validation boundary:
- Local host tests validate workflow source contracts and installer behavior;
  they do not execute GitHub Actions. The current runtime cannot resolve
  Debian package mirrors and direct package downloads also fail, so NASM,
  QEMU,
  and OVMF remain unavailable here. No native assembly, kernel link, or
  QEMU/OVMF boot is claimed by this milestone.
- `make doctor` and `make native-build` remain authoritative local readiness
  checks. AP startup, INIT/SIPI delivery, CR3 activation, TLB invalidation, and
  multicore execution remain disabled.

## Milestone 96 — fail-closed native toolchain bootstrap preflight

- Hardened `tools/bootstrap_toolchain.sh --apply`: bounds each HTTP/HTTPS
  package-index acquisition to 15 seconds by default, disables automatic
  retries, then queries `apt-cache policy` and requires a nonempty install
  candidate for each requested package before starting installation. The
  timeout is configurable with positive-integer `APT_ACQUIRE_TIMEOUT`. It
  stops with a distinct error if apt indexes cannot be queried or any package
  has no candidate. This addresses Debian's behavior where `apt-get update`
  can return success while warning that all configured mirror fetches failed.
- Expanded `tools/test_bootstrap_toolchain.py` to six tests. They verify
  dry-run non-mutation, bounded update options, update-before-install ordering,
  successful candidate checks, invalid timeout rejection, update failure
  handling, candidate-query failure handling, and the no-candidate-after-
  successful-update case. In all failure cases, no install command is run.
- Updated README instructions to prefer the guarded bootstrap script over a
  direct package-install command.
- Focused validation: bootstrap tests 6 PASS; Bash syntax, Python compilation,
  and `git diff --check`: PASS.

Toolchain acquisition attempt on 2026-12-11:
- `apt-get update` could not resolve `deb.debian.org` for the trixie,
  trixie-updates, or trixie-security repositories. The package-list directory
  remains empty; `apt-cache policy` provides no candidates for NASM, QEMU, or
  OVMF. The first direct update attempt explicitly used 10-second HTTP/HTTPS
  timeouts and zero retries and reported DNS failures.
- The first unbounded `tools/bootstrap_toolchain.sh --apply` attempt exceeded
  the execution window while apt retried mirror connections. After adding a
  configurable 15-second timeout and disabling retries, a second live attempt
  completed preflight with exit 4: `apt-get update` warned that all indexes
  failed, `apt-cache policy nasm qemu-system-x86 ovmf` returned no candidates,
  and the bootstrap stopped before `apt-get install`. No packages were
  installed. No alternate assembler or emulator was substituted.
- The final `make doctor` reports native build and virtual boot BLOCKED;
  `make native-build` exits 2 at prerequisite preflight. No build lock,
  staging directory, or backup directory was created.
- Available: `lld-link`, `ld.lld`, and Python 3. Missing: NASM,
  `qemu-system-x86_64`, OVMF_CODE, and OVMF_VARS. Native assembly/link and
  virtual boot remain BLOCKED. No QEMU/OVMF boot or physical-hardware test is
  claimed.

This milestone hardens acquisition preflight only. It does not claim the
requested first native assembly/link cycle. Kernel startup, AP startup,
INIT/SIPI delivery, CR3 activation, TLB invalidation, and multicore execution
remain disabled.

## Milestone 95 — interactive QEMU firmware safety

- `tools/run_qemu.sh` now obtains CODE/VARS from the shared resolver used by
  `make doctor` and `tools/qemu_boot_test.py`. It cannot independently combine
  different OVMF variants, and invalid, partial, empty, unreadable, aliased, or
  unverifiable explicit firmware pairs are rejected before QEMU starts.
- Interactive launches now use a unique writable VARS copy under a private
  directory in `build/`; an EXIT trap removes it after QEMU exits or a handled
  signal. The former fixed `build/OVMF_VARS.fd` path is neither written nor
  overwritten. The runner verifies both BOOTX64.EFI and KERNEL.BIN are present.
- Added `tools/test_run_qemu.py` with five fake-QEMU shell integration tests.
  They cover paths containing spaces, correct writable/readonly pflash use,
  source-template preservation, cleanup on successful, failing, and signaled QEMU exits,
  legacy-path preservation, hard-link alias rejection, and partial explicit
  configuration rejection. The tests do not emulate firmware or execute the
  kernel.
- Focused host validation: `tools/test_run_qemu.py`: 5 PASS;
  `tools/test_environment.py`: 8 PASS; `tools/test_qemu_boot.py`: 21 PASS;
  shell syntax and `git diff --check`: PASS.
- Native NASM assembly/link and QEMU/OVMF boot remain unverified because NASM,
  QEMU, and OVMF are unavailable in this environment.

## Milestone 94 — OVMF firmware file-identity preflight

- The shared `tools/ovmf_firmware.py` resolver now uses filesystem identity
  checks, in addition to resolved-path comparison, to reject CODE/VARS paths
  that are hard links to the same file. Automatic discovery skips such pairs.
- The QEMU boot-test entry point independently applies the same check for
  callers that bypass the resolver. Failure to verify file identity fails
  closed before QEMU launch.
- Added explicit/automatic hard-link regressions and a direct-harness test for
  identity-check failure. These tests exercise host preflight behavior only.
- NASM, QEMU, and OVMF remain unavailable. No native assembly, kernel link,
  virtual firmware boot, or physical-hardware validation is claimed.

## Milestone 93 — isolated QEMU firmware-variable overlays

- `tools/qemu_boot_test.py` now creates one private temporary directory per
  boot-test invocation and copies the OVMF VARS template into that directory.
  QEMU receives only the writable per-run overlay; the source template is
  never used as a writable pflash device.
- The temporary overlay and directory are removed after QEMU stops on every
  result path, including READY, FATAL, TIMEOUT, and EARLY_EXIT. Launch errors
  also unwind the temporary directory. A fixed `OVMF_VARS.boot-test.fd` path
  is no longer created or overwritten.
- Fake-QEMU regressions verify the overlay contains the template bytes, the
  original VARS file is unchanged, a pre-existing file at the former fixed
  path remains unchanged, and the per-run overlay and directory are gone after
  QEMU exits.
- Focused validation: `tools/test_qemu_boot.py`: 17 PASS;
  `tools/test_environment.py`: 8 PASS. These are host-side tests only.
- Native NASM assembly, kernel link, QEMU/OVMF boot, and hardware validation
  are not claimed. The AP startup and multicore safety boundary is unchanged.

## Milestone 92 — paired OVMF firmware preflight

- Added `tools/ovmf_firmware.py` as the shared resolver used by
  `tools/check_environment.py` and `tools/qemu_boot_test.py`. Automatic
  discovery now considers only explicit CODE/VARS pairs from one known
  directory and firmware variant, including separate standard and 4-MiB OVMF
  layouts. It never combines individually discoverable but mismatched files.
- Explicit firmware configuration must include both `OVMF_CODE` and
  `OVMF_VARS` (or both CLI overrides). Both paths must resolve to distinct,
  readable, nonempty files. A partial or invalid explicit pair blocks VM
  readiness; it is not silently mixed with automatic discovery.
- Added tests for complete explicit pairs, partial configuration, empty or
  invalid files, missing firmware, and mixed automatic variants. QEMU boot
  testing and `make doctor` now share the same resolver and pair diagnostics.
- Native prerequisites remain unavailable in this execution environment:
  NASM, QEMU, and OVMF are absent; package repository access failed. No native
  assembly, kernel link, QEMU/OVMF boot, or physical-hardware validation is
  claimed. AP startup, INIT/SIPI, CR3 activation, TLB invalidation, and
  multicore execution remain disabled.

## Milestone 91 — native prerequisite preflight regression

- Revalidated the Milestone 90 source snapshot with all five bounded host
  groups: `make check-audit`, `make check-boot`,
  `make check-build-transaction`, `make check-firmware`, and `make check-memory`
  all passed independently. The audit checked 39 NASM source/object pairs,
  one standalone flat image, three linker invocations, 129 exported symbols,
  107 call-entry stack frames, and 40 assembly files for local-label scope.
- Added `tools/test_native_preflight.py` (2 tests) to `make check-boot`. The
  test hides NASM in a temporary PATH, preserves a sentinel in an existing
  `build/` directory, and verifies `make native-build` fails at the required
  environment gate without creating `.build.lock`, a staging directory, or a
  backup directory, and without altering the sentinel. It also verifies that
  `check_environment.py --require-build` reports BLOCKED.
- Added the new test to audit-time Python compilation and test-group coverage.
  The source tree remains free of any claims that source/reference tests
  constitute native assembly or runtime validation.
- Native tools present: `lld-link`, `ld.lld`, and Python 3. Missing: NASM,
  `qemu-system-x86_64`, `OVMF_CODE`, and `OVMF_VARS`. A package-index refresh
  with `apt-get update` timed out against configured Debian mirrors. No
  substitute assembler was used. `make native-build` exited during prerequisite
  preflight before lock acquisition; a before/after top-level tree comparison
  confirmed that no build outputs or staging state were changed.
- No NASM assembly, native link, relocation inspection from a project build,
  QEMU/OVMF boot, or physical-hardware validation was performed. AP startup,
  INIT/SIPI delivery, CR3 activation, TLB invalidation, and multicore execution
  remain disabled.

## Milestone 90 — concrete AP resource lifecycle dispatcher (source-contract validation)

- Added `ap_trampoline_resources_lifecycle_dispatch` and its fixed 112-byte
  adapter bundle. It connects the existing allocation, map/recovery, bind,
  initialize, retire, unmap, bounded teardown, and owner-checked release APIs.
- The dispatcher requires a caller-supplied launch-state callback proving the
  AP never used the target root before teardown. It validates nested teardown
  and finalizer context identity, exact one-page PTE/ledger agreement, map
  completion, root DESTROYED state, and root-inventory absence before release.
- Added `page_access_free_contains` to reconcile complete coalesced free
  extents against the owner ledger. Partial/conflicting release state fails
  closed. The bounded teardown controller supports ledger-backed 4-KiB leaves;
  huge or untracked residual mappings still block finalization.
- Dispatcher source-contract suite: 16 PASS; ABI audit regression suite:
  6 PASS. All five bounded host groups passed independently. The ABI audit
  checked 39 source/object pairs, 129 exports, 107 call-entry stack checks,
  and 40 assembly source files for local-label scope.
- These checks are static/reference-only. NASM, QEMU, and OVMF are unavailable;
  no native assembly, link, firmware boot, or hardware validation is claimed.
  AP startup, INIT/SIPI delivery, CR3/TLB changes, and multicore execution
  remain disabled.

## Milestone 88 — AP stack guard-page reservations (source-contract validation)

- Added a root-scoped registry for one unmapped 4-KiB page immediately below
  each AP stack. The 56-byte reservation ABI binds the guard to the target
  root, full stack extent, APIC ID, launch generation, owner tag, and 48-/57-bit
  canonical width. The registry has 256 bounded rows and fails closed when
  busy or inconsistent.
- New reservations require an inactive/unsealed root, IF=0, a valid mapping
  ledger, and absent guard/stack translations. Exact re-registration is
  idempotent only for the same launch identity to support mapping and recovery.
- Both the generic 4-KiB/2-MiB map planner and the lifecycle-ledger writer
  reject ranges overlapping a guard reservation. Full-commit planning is
  rechecked under the shared mutation lock.
- AP mapping reserves before its first page callback. The guard remains live
  after successful mapping and through mapping, ledger, and rollback recovery.
  Rollback removes the CPU-local and stack leaves first; guard release then
  independently verifies every stack PTE absent. A failed guard release has a
  retryable zero-mapping `ROLLBACK_REQUIRED` state.
- Retired-root finalization forgets guard rows only after empty-root and SMP
  quiescence proofs, while the root is permanently RETIRING and non-mappable.
- Focused guard registry/planner/rollback/root-retirement suite: 28 PASS.
  AP mapping suite: 94 PASS. ABI audit: 124 exported symbols and 99 call-frame
  checks; local-label scope audit: 40 assembly sources.
- All five bounded host groups passed independently: `make check-audit`,
  `make check-boot`, `make check-build-transaction`, `make check-firmware`,
  and `make check-memory`. Aggregate `make check` was not run as one command.
- `make doctor`: native build BLOCKED because NASM is missing; virtual boot
  BLOCKED because QEMU and `OVMF_CODE`/`OVMF_VARS` are missing. `make
  native-build` stopped safely during prerequisite preflight; no assembly or
  native link occurred.
- Python tests are reference/source-contract checks. No native assembly,
  firmware boot, or hardware behavior is claimed. AP startup, INIT/SIPI,
  target-root activation, CR3/TLB changes, and multicore execution remain
  disabled.

## Milestone 87 — AP resource alias verification and initialization (source-contract validation)

- Added the opt-in `ap_trampoline_resources_initialize` operation. It validates
  complete active-root writable, supervisor-only, NX, effective-WB aliases for
  both AP resource extents, registers the exact aliases, and zeroes the full
  allocator-owned pages. The 88-byte initialization context uses the 40-byte
  mode-aware page-access registry.
- Focused initializer suite: 15 PASS; page-access canonicality, ownership,
  alias, and zero-before-use checks pass. All five host groups passed at the
  time. Native assembly/link, QEMU/OVMF boot, and hardware validation remain
  unavailable and unclaimed.
- Initialization remains opt-in and is not connected to AP startup.

## Milestone 86 — AP mapping recovery (source-contract validation)

- Added `ap_trampoline_resources_map_recover`,
  `ap_trampoline_resources_ledger_recover`, and
  `ap_trampoline_resources_map_rollback_recover`. All share the mapper's full
  request/root, inactive-root, ledger, generation, extent, storage-disjointness,
  and capacity preflight.
- Mapping recovery verifies the pending translation and retries a map only
  after exact absence; ledger recovery never remaps; rollback recovery removes
  only ledger-owned pages in reverse order.
- Focused AP mapping suite: 94 PASS. At that milestone all five bounded host
  groups passed independently. The current Milestone 88 audit is the
  authoritative source/ABI check count.
- Native assembly/link, QEMU/OVMF boot, and hardware validation remained
  unavailable and are still not claimed.

## Milestone 85 — AP resource mapping adapter (source-contract validation)

- Added `ap_trampoline_resources_map`, a pagewise adapter for the allocated AP
  stack and CPU-local extents. It validates the inactive target root, request
  root identity, resource/page bounds, virtual and physical non-overlap,
  aliased control/storage ranges, and configured ledger capacity/occupancy
  before the first page-table callback.
- Each `map_page` callback reports a one-page outcome. A definite commit is
  independently checked with `verify_page`; only an exact-present result is
  published as a one-page lifecycle-ledger record before the next page.
  Existing destinations are rejected. Definite failure/conflict rolls back
  only transaction-owned, already-ledgered pages in reverse order.
- Uncertain commit or failed post-commit verification retains the pending
  VA/PA/kind tuple in `MAPPING_RECOVERY`. Ledger failure retains the
  committed-but-unledgered state. Runtime recovery entry points are added in
  Milestone 86; active-root writable-WB alias resolution, actual zeroing, and
  guard pages remain unimplemented.
- The mapper runs after physical allocation and before
  `ap_trampoline_resources_bind`; the binder remains the final full-range
  allocator-owner and root/cache-policy proof. AP startup remains disconnected.
- Focused suites: AP resource mapping/reference/source-contract 86 PASS;
  AP resource allocation 20 PASS.
- All five bounded host groups passed independently: `make check-audit`,
  `make check-boot`, `make check-build-transaction`, `make check-firmware`,
  and `make check-memory`. The audit checked 39 NASM source/object pairs,
  one separately packaged flat image, three linker invocations, 115 exported
  symbols, and 94 call-entry stack checks. `git diff --check` passed.
- `make doctor`: native build BLOCKED because NASM is missing; virtual boot
  BLOCKED because QEMU and `OVMF_CODE`/`OVMF_VARS` are missing. No native
  assembly, kernel link, QEMU/OVMF boot, or hardware validation is claimed.
- The aggregate `make check` was not run as one command. AP startup,
  INIT/SIPI delivery, CR3 activation, TLB invalidation, and multicore execution
  remain disabled.

## Milestone 76 — UEFI low-memory AP trampoline handoff (source-contract validation)

- Added the UEFI loader path for `EFI/PROJECT/APTRAMP.BIN`; it allocates one
  `EfiLoaderData` page with `AllocateMaxAddress` and rejects page bases outside
  `0x1000..0xFF000` or not aligned to 4096 bytes.
- The file reader accumulates short reads to 4096 bytes, rejects premature EOF,
  uses a separate one-byte probe to reject trailing file data, and validates
  the immutable header plus EMPTY mailbox before publishing BootInfo v2.
- BootInfo protocol is now version 2 / 176 bytes. The physical page/size is
  passed to the kernel and represented as the fifth explicit memory reservation.
- Focused source-contract suite: 11 tests. This does not execute NASM or UEFI.
- `make check-audit`: PASS; build manifest checked 37 NASM source/object pairs
  plus one separately packaged flat image; ABI audit resolved 106 exported
  symbols and 84 call-entry stack checks.
- `make check-boot`: PASS, including the 11 new AP trampoline loader checks.
- `make check-build-transaction`: PASS (8 tests).
- `make check-firmware`: PASS.
- `make check-memory`: PASS.
- All five bounded host-validation groups passed independently; aggregate
  `make check` was not run as one command.
- `make doctor`: native build BLOCKED because NASM is missing; virtual boot
  BLOCKED because QEMU and `OVMF_CODE`/`OVMF_VARS` are missing.
- `make native-build`: stopped safely at prerequisite preflight before any
  NASM assembly or native link was attempted.
- Native assembly/link and QEMU/OVMF boot remain unverified; AP startup and
  INIT/SIPI delivery remain disconnected. No physical hardware is claimed.

## Milestone 75 — AP trampoline source and packaging validation

- `make check-audit`: PASS. Build manifest checked 37 NASM source/object pairs,
  one separately packaged standalone flat image, and all three linker command
  paths. ABI audit resolved 106 exported symbols and 84 call-entry stack
  checks; linker layout, position-independence, UEFI handoff, Python compile,
  test schedule, and shell syntax checks passed.
- `make check-boot`: PASS, including 15 artifact-verifier tests and the AP
  trampoline artifact header/mailbox checks.
- `make check-build-transaction`: PASS (8 tests). The fake NASM tool emits a
  4096-byte placeholder for `-f bin`, allowing the transaction tests to reach
  promotion/rollback logic. This is not real assembly.
- `make check-firmware`: PASS.
- `make check-memory`: PASS, including 73 AP trampoline reference/source
  contract tests.
- All five bounded host-validation groups passed independently.
- `make doctor`: native build BLOCKED because NASM is unavailable; virtual boot
  BLOCKED because QEMU and `OVMF_CODE`/`OVMF_VARS` are unavailable.
- `make native-build`: stopped safely during prerequisite preflight. No native
  NASM assembly, kernel link, QEMU/OVMF boot, INIT/SIPI delivery, AP startup, or
  multicore execution is claimed.
- The standalone image build and artifact rules are covered by source and
  synthetic-artifact tests only. Milestone 76 adds a low-page loader path, but
  the preparer is still not called by startup. No APIC ICR writes or AP online admission are enabled.
- No USB or target SSD was accessed or modified.

## Milestone 74 — BSP APIC discovery and AP-start planning (source-only validation)

- `make check-audit`: PASS after the APIC source and startup-order audits were
  added; the build manifest checked 36 NASM source/object pairs, the ABI audit
  resolved 105 exported symbols and 83 call-entry stack checks, and linker-
  layout, position-independence, UEFI handoff, Python compile, test schedule,
  and shell checks passed.
- `make check-boot`: PASS, including the expanded kernel startup contract.
- `make check-build-transaction`: PASS (8 tests).
- `make check-firmware`: PASS.
- `make check-memory`: PASS, including 42 APIC discovery tests.
- Focused startup safety/order suite: PASS (11 tests).
- Native NASM assembly/link remains BLOCKED because NASM is unavailable.
  QEMU, `OVMF_CODE`, and `OVMF_VARS` are also unavailable.
- APIC validation is source/reference-only. No APIC MSR write, APIC MMIO map,
  ICR write, IPI, AP startup, IDT vector registration, or real firmware boot
  was performed. The INIT/SIPI structure is a command template only, with a
  zero SIPI vector pending a separately validated low-memory trampoline.
- Startup now parses ACPI/MADT before `paging_smp_init`; the BSP APIC probe is
  nonfatal and runs after the BSP-only SMP coordinator is initialized.

No USB or target SSD was accessed or modified. APs remain offline. Project
Assembly remains an early OS bootstrap, not an installable desktop OS.

---

## Milestone 68 source validation status

Milestone 68 adds the registry/cache-policy gate before page-table mapping
publication. For this release, record these distinct validation layers:

- Focused mapping-policy reference/source-contract suite: 43 tests passed.
- `make check-audit`: PASS; source structure, 32-pair source/object manifest,
  ABI/linkage, linker-layout, source position-independence, UEFI handoff,
  Python compilation, test-group wiring, and shell syntax audits passed.
- `make check-boot`: PASS.
- `make check-build-transaction`: PASS (8 tests).
- `make check-firmware`: PASS; all MCFG, ECAM, AML, memory-inventory, and
  alias-guard reference/source-contract suites passed.
- `make check-memory`: PASS; allocator, direct-map, cache-policy, paging,
  unmap, boot-map, address-space, and 43 mapping-policy cases passed.
- Aggregate `make check`: INCOMPLETE; its 180-second execution window expired
  during `check-build-transaction`. That group then passed independently
  (8 tests), as did each of the five bounded groups.
- Native assembly/link is not yet available because NASM is missing. QEMU and
  OVMF_CODE/OVMF_VARS are unavailable; no virtual firmware boot is claimed.
- The startup path still does not construct/seal the full page-table root
  inventory or call ECAM authorization. No ECAM mapping, PCI configuration
  access, or physical-device test is claimed.
- No USB or target SSD was accessed or modified.

---

## Finalized ELF relocation validation (Milestone 51)

The native build now performs a second kernel link with `--emit-relocs` and
runs `tools/check_relocations.py` against the resulting x86-64 ELF executable.
The audit permits only PC-relative relocation types in allocated kernel
sections, plus exactly two `R_X86_64_64` image-relative fields in the 32-byte
transport header (`kernel_entry` at offset 16 and `__kernel_memory_size` at
offset 24). It checks the entry symbol, scalar runtime footprint, image file-end symbol,
header/text/rodata/data/BSS section properties, and relocation target bounds.
The artifact verifier compares the flat file size with the finalized ELF
`__image_file_end` symbol rather than trusting the map's location-counter column.
The relocation ELF and map are retained as build diagnostics.

This audit is wired into `make build`; it cannot report actual project
relocation results until NASM has assembled the project's object files. A
synthetic LLD smoke test verifies the parser and linker output format only.
The retained absolute header fields are image offsets/scalars in a zero-origin
flat image, not relocated runtime pointers. A synthetic LLD test also checks
both a populated and an empty aligned `.data` section; this caught and fixed a
file-end accounting edge case when the last output section is empty. This
milestone does not implement runtime relocation or prove execution at multiple
UEFI load bases.

# Native Build and Virtual Boot Validation Status

## Milestone 43 audit

This milestone records the first native-validation attempt after the startup
safety contract. It does not claim that the UEFI application or kernel has
been assembled, linked, or booted.

### Host-side checks

- `make check`: PASS.
- `python3 tools/check_environment.py`: PASS as a diagnostic command; it
  reports missing prerequisites and returns normally unless a strict mode is
  requested.
- `make build`: BLOCKED during prerequisite preflight because NASM is absent.
- Build-directory preservation probe: PASS. A sentinel placed in `build/`
  remained intact after the failed build preflight, confirming that the build
  script does not remove existing output before checking prerequisites.
- Package-index refresh (`apt-get update`): TIMED OUT while contacting the
  configured Debian mirrors. No packages were installed.
- `git status`: clean after the audit.

### Missing prerequisites

| Component | Status | Purpose |
|---|---|---|
| NASM | Missing | Assemble UEFI loader and kernel objects |
| `lld-link` | Present | Link the UEFI PE/COFF application |
| `ld.lld` | Present | Link the flat kernel image |
| Python 3 | Present | Source checks and test harness |
| `qemu-system-x86_64` | Missing | Execute the UEFI boot test |
| OVMF_CODE | Missing | UEFI firmware executable image |
| OVMF_VARS | Missing | Writable UEFI variable-store template |

On Debian/Ubuntu, install the missing components with:

```sh
sudo apt-get install nasm qemu-system-x86 ovmf
```

LLVM linker tools are already available in the audited environment. If they
are absent on another build host, install the distribution's `lld` package as
well.

### Required validation sequence

After the prerequisites are installed:

1. Run `make doctor` and confirm native-build and VM readiness.
2. Run `make check`.
3. Run `make build` and inspect the generated EFI and kernel artifacts.
4. Run `make boot-test` and require the explicit kernel-idle marker.
5. Investigate all serial and QEMU stderr output on failure; do not treat a
   fake-QEMU regression test as a firmware boot result.
6. Only after repeatable VM success should a separate physical-hardware test
   plan be considered. Do not write to the user's USB drive or SSD as part of
   this validation stage.

### Paging safety gate

Address-space activation remains disconnected from startup. The readiness
ledger is not permission to load CR3. No paging-root activation, TLB
invalidation, USB write, or target-SSD write is authorized by this milestone.

**Result:** Host-side source/reference validation is green. Native assembly and
linking, real QEMU/OVMF boot, and physical-hardware validation remain blocked
or unperformed. This project is not an installable desktop operating system.

## Milestone 45 — Native assembly verification attempt

The native build was retried after Milestone 44. The toolchain bootstrap was
explicitly invoked with `--apply`, but `apt-get update` timed out while
contacting the configured Debian trixie, trixie-updates, and security mirrors.
The package manager did not reach the installation step; NASM, QEMU, and OVMF
remain unavailable.

Validation performed in this milestone:

- Full `make check`: PASS, including the toolchain bootstrap regression tests.
- Build-manifest audit: all 23 NASM source/object pairs are accounted for and
  each declared object is linked exactly once.
- `make build`: BLOCKED by the environment preflight because NASM and VM
  firmware/emulator prerequisites are absent. No assembly or link step ran.
- Build preservation probe: PASS; a pre-existing sentinel in `build/` remained
  unchanged after the blocked build attempt.
- `git diff --check`: PASS.

No claim is made that NASM syntax, object generation, PE/COFF linking, UEFI
firmware behavior, or kernel execution has been validated. The next required
step is to restore package-repository access or provide NASM through a trusted
local package source, then run the actual assembly and link pipeline before
attempting QEMU/OVMF.

No USB drive or target SSD was accessed. Paging activation remains disconnected
from startup. The project remains an early OS bootstrap, not an installable
desktop operating system.


## Milestone 46 — Pre-assembly dependency audit

A trusted NASM package could not be downloaded in this execution environment.
The official Debian Trixie package index identifies NASM 2.16.03-1 for amd64,
but direct HTTPS requests to Debian package mirrors failed because DNS
resolution is unavailable in the build container. The configured apt sources
remain unchanged, and no packages were installed.

To improve validation while native assembly remains blocked, the build-manifest
audit now recursively checks every literal NASM `%include` reachable from all
23 assembled source files. It resolves include paths using each command's explicit
`-I` directories, and reports missing
nested includes before the build can remove prior output. Regression tests
cover valid nested includes and missing nested includes.

Validation performed:

- Full `make check`: PASS.
- Build manifest: 23 NASM source/object pairs and both linker invocations
  verified; every produced object is linked exactly once.
- Recursive include dependency audit: PASS for the current source tree.
- Build-manifest regression tests: 7 PASS.
- Python compilation and shell syntax checks: PASS.
- `git diff --check`: PASS.
- Native assembly/link: BLOCKED; NASM is not installed and Debian mirror
  hostnames cannot be resolved from this container.
- QEMU/OVMF: still unavailable; no VM boot performed.

This dependency audit is static validation only. It does not parse NASM syntax,
produce object files, or prove linker compatibility. No USB or target SSD was
accessed; paging activation remains disconnected from startup.

## Milestone 47 — Hosted native-build and VM-boot workflow

This execution environment cannot resolve Debian package hosts and cannot
establish outbound HTTPS connections. The official Debian Trixie amd64 NASM
package page identifies version 2.16.03-1, but the package cannot be fetched
from this container. No package was installed.

To create a route to actual assembler/linker and firmware validation, a hosted
CI workflow was added at `.github/workflows/native-validation.yml`. It runs on
push, pull request, or manual dispatch using an Ubuntu 24.04 runner. It installs
NASM, LLVM lld, QEMU, OVMF, Python, and Make; then runs `make doctor`, `make
check`, `make build`, and the real QEMU/OVMF boot harness. Build artifacts and
serial/QEMU diagnostics are retained as workflow artifacts even when a later
step fails.

A host-side regression test checks that the workflow retains its triggers,
prerequisite packages, native build gate, real VM boot gate, diagnostic upload,
and lack of physical-disk write commands. The workflow file was also parsed
locally as YAML.

Validation performed in this container:

- Full `make check`: PASS, including five workflow guard tests.
- Workflow YAML parse: PASS.
- Shell syntax and Python compilation: PASS.
- Native assembly/link: BLOCKED; NASM is unavailable and outbound network
  access is disabled at DNS/connection level.
- Real QEMU/OVMF boot: NOT RUN; QEMU and OVMF are unavailable.
- Hosted CI execution: NOT RUN; this checkout has no external GitHub remote.

The workflow provides an external validation path once this repository is
pushed to a GitHub repository; it is not evidence that assembly, linking, or
boot have succeeded. No USB or target SSD was accessed. Paging activation
remains disconnected from startup. This remains an early OS bootstrap, not an
installable desktop operating system.


## Milestone 48 — Assembly ABI and linker-symbol audit

A source-level interface audit found and corrected one System V AMD64 stack
alignment defect in `aml_parse_namestring`. The routine calls its local
NameSeg-character validator. Its entry stack is now adjusted by eight bytes
before those calls, and all three parser return paths unwind with `lea rsp,
[rsp + 8]` so the carry flag (the parser's status result) is not modified.

Added `tools/check_abi.py`, integrated into `make check`. It verifies that
every declared `GLOBAL` has a label, exported names are unique, every `EXTERN`
resolves to another assembly export or a linker-script symbol, and the first
call in exported routines/callable helpers has a provably aligned stack. It
also checks the Win64 UEFI entry/helper call frames reserve the required
32-byte shadow space. Five focused regression tests cover alignment checks,
misalignment detection, Win64 shadow space, and carry-preserving stack unwind.

Validation in this environment:

- `make check`: PASS.
- ABI/linkage audit: PASS; 60 exported symbols, all `EXTERN` references
  resolved, 49 call-entry stack checks.
- ABI regression tests: 5 PASS.
- Python compilation and shell syntax checks: PASS.
- Native NASM assembly/link: BLOCKED; NASM remains unavailable.
- QEMU/OVMF boot: NOT RUN; QEMU and OVMF remain unavailable.
- No USB or target SSD was accessed; paging activation remains disconnected
  from startup.

This is static source validation only. The ABI audit does not prove instruction
encoding, relocations, linker output, firmware behavior, or execution. Native
assembly/link and real VM boot are still required.


## Milestone 49 — Linker and binary-layout audit

Added `tools/check_linker_layout.py` to enforce the kernel's flat-image
contract before a native build: zero image origin, `kernel_entry` entry symbol,
page-separated header/text/rodata/data/BSS output sections, retained 32-byte
header fields, BSS-inclusive runtime-size symbols, the flat-binary linker mode,
and the UEFI loader's base-plus-entry-offset transfer. Six regression tests
exercise the repository contract and representative broken variants.

Strengthened `tools/verify_artifacts.py` to inspect the generated EFI PE32+
headers, AMD64 machine type, EFI subsystem, section bounds/alignment/overlap,
and executable entry-point placement. Kernel verification now compares the
32-byte transport header against `kernel.map`, checks the page-aligned entry
offset against `kernel_entry`, checks file size against `__image_file_end`,
checks runtime size against `__kernel_memory_size`, and confirms ordered
page-aligned output sections. Seven focused artifact-verifier tests cover
valid files and representative corrupt/mismatched outputs.

The LLD 17 linker script was independently exercised with a minimal synthetic
x86-64 object built by Clang's integrated assembler. The resulting flat image
was 12,296 file bytes, declared 20,480 runtime bytes, placed the entry at
0x1000, and placed BSS at 0x4000; its header and linker map passed the new
artifact-validation routines. A separate synthetic COFF object was linked by
`lld-link` into an AMD64 EFI-subsystem PE32+ image; the new PE validator
confirmed its section bounds and executable entry point. The linker script
now also contains link-time assertions for the zero-offset 32-byte header,
page alignment, file-before-BSS ordering, and the loader's 4-MiB runtime
allocation limit. These smoke tests validate linker mechanics on fixtures
only. They do not assemble or validate the project's 23 NASM source files.

Validation in this container:

- Full `make check`: PASS; 173 unit-test cases across 14 test suites, plus
  source, build-manifest, ABI, linker-layout, Python compilation, and shell
  syntax checks.
- Linker layout audit: PASS; six focused regression tests.
- Artifact verifier: eight regression tests for PE metadata/sections and
  kernel header/linker-map consistency.
- Synthetic LLD 17 flat-binary smoke test: PASS; header, entry offset, runtime
  footprint, BSS placement, and output map all matched.
- Synthetic `lld-link` EFI PE32+ smoke test: PASS; AMD64 machine, EFI
  subsystem, section bounds, and executable entry point passed verification.
- `make build`: BLOCKED safely at native preflight; NASM is missing. No
  project NASM object was assembled and no project EFI/kernel binary was linked.
- Build preservation probe: PASS; the prior build-directory sentinel remains
  present after `make build` exits at preflight.
- QEMU/OVMF: NOT RUN; QEMU, OVMF_CODE, and OVMF_VARS remain unavailable.
- `git diff --check` and Git integrity checks: PASS.
- No physical USB or SSD is accessed; paging activation remains disconnected
  from startup.

## Milestone 50 — Kernel position-independence audit

Added `tools/check_position_independence.py` and integrated it into
`make check`. It checks all 22 kernel NASM modules for `BITS 64` and
`DEFAULT REL`, rejects `DEFAULT ABS`, explicit absolute memory operands,
symbol-valued address immediates, and symbol-plus-register memory expressions,
and permits only the two documented address/size fields in `.kernel_header`.
It also checks the zero-origin linker contract and UEFI's base-plus-entry-offset
handoff. Eleven regression tests cover these rules and representative invalid
source forms.

The audit found a runtime callback-address defect in
`kernel/mm/direct_map_install.asm`: an immediate `mov rdx,
direct_map_install_target_validate` embedded the link-time image offset, but
the callback validation compares against a runtime function pointer at the
firmware-selected kernel load base. It now uses RIP-relative `lea rdx,
[rel direct_map_install_target_validate]`. This opt-in installer is not called
by startup, but the old construction would have rejected its callback when the
load base was nonzero.

The only address-sized symbol initializers accepted by the audit are the
transport-header `kernel_entry` offset and scalar `__kernel_memory_size` value.
Symbol differences such as GDT descriptor limits cancel the common image base
and remain link-time constants. The remaining code/data references use
RIP-relative memory addressing or PC-relative control transfers.

The audit is source-level only. It does not parse NASM objects, inspect emitted
ELF relocation records, or execute the kernel at multiple load bases. Actual
NASM assembly/link, relocation inspection, QEMU/OVMF boot, and hardware testing
remain required. Startup still does not activate a new address space. No USB
or target SSD was accessed.

## Milestone 53 — ELF metadata boundary hardening

The relocation auditor now rejects malformed section-name string tables,
invalid symbol-table local boundaries, non-null first symbol entries,
unsupported reserved/extended symbol section indices, and truncated or
inconsistent program-header tables. Five focused regression cases were added;
`tools/test_relocations.py` passes all 22 tests, Python compilation passes, and
`git diff --check` passes.

Native assembly and UEFI/QEMU validation remain blocked in this environment:
NASM, QEMU, and OVMF are not installed, and previous package-index refreshes
could not reach configured Debian mirrors. No claim of native build or firmware
boot success is made.


## Milestone 54 — ELF symbol binding boundary validation

The relocation auditor now enforces the ELF symbol table's `sh_info` local
symbol boundary. It rejects a boundary that omits the null symbol, a non-local
symbol inside the local prefix, or a local symbol after the prefix. Three new
synthetic malformed-ELF tests were added; `tools/test_relocations.py` passes all
25 cases. Python compilation and `git diff --check` pass.

A full `make check` attempt did not complete within the available execution
window; it reached the paging-space test after earlier suites had passed. The
paging-space suite and activation-readiness suite pass when run independently.
Native assembly/link and QEMU/OVMF remain blocked by missing NASM, QEMU, and OVMF.
No hardware was accessed, and paging activation remains disconnected from
startup.


## Milestone 55 — bounded UEFI kernel-file reads

The bootloader now reads `KERNEL.BIN` in a bounded loop until the UEFI file
protocol reports EOF. Successful short reads are accumulated at the next
unwritten destination address. The loader rejects a returned byte count larger
than the requested chunk, an empty file, and a file that reaches the 4 MiB
allocation ceiling. Six source-level regression tests cover the loop's
bounds, offset progression, EOF handling, and empty-file rejection.

Focused validation passed: the six bootloader read tests, source audit, build
manifest audit (23 source/object pairs), QEMU harness regression tests (13),
Python compilation, shell syntax checks, and `git diff --check`. These are
source/reference checks only. NASM is unavailable, so the UEFI application was
not assembled or linked; QEMU/OVMF are unavailable, so firmware boot was not
performed. The complete `make check` target did not complete within the
execution window; its final address-space suites passed when run individually.
No USB or target SSD was accessed, and paging activation remains disconnected
from startup.


## Milestone 56 — bounded host-validation groups

The host-side validation Makefile is now organized into four independently
runnable targets: `check-audit` (source, ABI, manifest, compile, and shell
syntax checks), `check-boot` (boot/artifact/environment/harness regressions),
`check-firmware` (AML and UEFI inventory reference tests), and `check-memory`
(allocator, paging, and address-space reference tests). The existing `make
check` target remains the aggregate gate over all four groups. A new
`tools/test_check_groups.py` checks that the aggregate includes exactly those
groups and that all 34 `test_*.py` scripts are scheduled exactly once. The
hosted CI workflow now runs the four groups as separate named steps.

Validation in this environment:

- `make check-audit`: PASS, including Python compilation and shell syntax.
- `make check-boot`: PASS, including 12 regression test scripts.
- `make check-firmware`: PASS, including 7 reference test scripts.
- `make check-memory`: PASS, including 15 allocator/paging/address-space test
  scripts.
- Check-group integrity tests: 3 PASS.
- `make -n check`: PASS; aggregate expands to the four bounded groups.
- `git diff --check`: PASS.
- `make doctor`: correctly reports native build and VM boot as BLOCKED.

The four groups were executed separately; the aggregate `make check` command
was not rerun as one command in this execution window. None of these checks
executes the NASM implementation. NASM, QEMU, and OVMF remain unavailable, so
no native project assembly/link or actual firmware boot is claimed. No USB or
target SSD was accessed, and paging activation remains disconnected from
startup.

## Milestone 57 — non-duplicating native CI build gate

The Makefile now exposes `native-build`, which invokes `build.sh` without
rerunning the Python host-test groups. The ordinary `build` target remains the
full developer gate: it depends on `check` and then recursively invokes
`native-build`. The hosted workflow already runs each bounded validation group
under a distinct step, so its native assembly/link step now calls
`make native-build` rather than `make build`. This preserves the source,
manifest, and environment preflights in `build.sh` while avoiding a second
execution of every host reference suite before assembly.

Validation performed:

- `make check-audit`: PASS.
- `make check-boot`: PASS.
- `make check-firmware`: PASS.
- `make check-memory`: PASS on an isolated rerun after an earlier aggregate
  command exceeded its execution window during the final activation test.
- `tools/test_ci_workflow.py`: PASS, including the native-build target wiring
  and diagnostic-artifact assertions.
- `make doctor`: native assembly and VM boot remain BLOCKED.
- `make native-build`: correctly stops during prerequisite preflight because
  NASM is missing; an existing build-directory sentinel remains intact.
- `make -n build` and `make -n native-build`: PASS; the full build target
  retains the check dependency, while the CI-only native target invokes only
  `build.sh`.
- `git diff --check`: PASS.

The container cannot resolve external hosts, so NASM/QEMU/OVMF could not be
acquired here. This checkout's `origin` is a local repository bundle, not a
hosted Git remote; the GitHub Actions workflow has not been triggered from this
checkout. No native NASM object generation, final EFI/kernel link, or QEMU/OVMF
boot is claimed. No USB or target SSD was accessed, and paging activation
remains disconnected from startup.


## Milestone 58 — transactional native build output

The native build no longer deletes the existing `build/` tree before assembly,
linking, and generated-artifact verification complete. It now acquires a
project-local build lock, records its PID, writes all outputs to a unique sibling
staging directory, passes that directory explicitly to the post-link artifact
verifier, and promotes the verified directory only after all build stages
succeed. If assembly, linking, relocation auditing, or artifact verification
fails before promotion, the old `build/` output is retained and the incomplete
staging directory is removed. If promotion has moved the old output aside but
cannot move the verified tree into place, the exit cleanup attempts to restore
the prior directory. Symlink and non-directory `build` paths are rejected.
`make clean` uses the same lock, so it cannot delete build output while a native
build or another cleanup operation is in progress.

The artifact verifier accepts `--build-dir` and defaults to the normal
`build/` path for existing manual use. The QEMU test harness now starts QEMU in
a private POSIX process group and terminates the full group during cleanup, so
helper processes cannot linger after timeout/readiness/fatal results. A focused
regression test verifies that no live process remains in the group when the
harness returns. The Makefile exposes a separate `check-build-transaction`
target with eight regression tests using fake NASM/LLD/mv executables. They cover
assembly failure, relocation-audit failure, and post-link verifier failure
preservation; failed-promotion rollback; successful replacement; symlink-path
rejection; concurrent-build lock rejection; and clean-vs-build lock enforcement.
The fake-tool suite tests transaction behavior only; it does not validate
assembler syntax, linker output, or executable machine code.

Validation for this milestone:

- `bash -n build.sh`: PASS.
- Source, build-manifest, linker-layout, and position-independence audits: PASS.
- Transaction tests: 8 PASS.
- Artifact verifier explicit staging-directory test: PASS.
- All five bounded host-validation groups passed when run individually.
- A combined `make check` attempt exceeded the command window during the
  transactional-build suite; its eight cases pass when run as the dedicated
  `make check-build-transaction` target.
- No NASM assembly, LLD project link, QEMU/OVMF boot, or hardware test was
  performed. The native toolchain and VM firmware remain unavailable in this
  environment.
- No USB or target SSD was accessed; paging activation remains disconnected
  from startup.


## Milestone 59 — UEFI ExitBootServices handoff audit

Added `tools/check_uefi_handoff.py` and eight regression tests. The audit
verifies that the loader's memory-map retry path contains only the expected
`GetMemoryMap` and `ExitBootServices` calls, uses the current map key, supplies
the fifth `GetMemoryMap` argument in the Microsoft x64 stack-argument slot,
keeps the retry count bounded, and enters a CLI/HLT failure path if the exit
sequence is exhausted. It also verifies that the successful path disables
interrupts, places the boot-information pointer in RDI, computes the kernel
entry in RAX, and performs no further calls before transferring control.

Validation performed:

- `tools/check_uefi_handoff.py`: PASS.
- `tools/test_uefi_handoff.py`: 8 PASS, including mutations for incorrect
  memory-map key, retry calls, missing retry initialization, post-exit calls,
  missing CLI, wrong fifth-argument stack slot, and failure-path calls.
- Native assembly/link and real QEMU/OVMF boot: NOT RUN; NASM, QEMU, and OVMF
  are absent in this environment.

This milestone adds a source-level contract guard only. It does not substitute
for assembled-code inspection or firmware execution. No USB or target SSD was
accessed; paging activation remains disconnected from startup.


## Milestone 60 — ACPI MCFG / PCIe ECAM allocation inventory

Added `include/mcfg_info.inc` and `kernel/firmware/mcfg.asm`. After ACPI root
validation identifies an MCFG table, startup validates its fixed envelope,
checksum, reserved header field, and 16-byte allocation-record stride. Each
allocation is checked for nonzero 1 MiB-aligned base, ordered bus bounds,
zero reserved field, nonwrapping physical end, physical-window overlap, and
same-segment bus-number overlap. Up to 32 valid allocations are retained;
invalid records and capacity truncation are reported without discarding later
valid records. Invalid table-level metadata marks the summary malformed.

The parser is metadata-only. No ECAM window is mapped or dereferenced, no PCI
configuration register is accessed, no BAR or command register is written, and
no device is enabled. The legacy CF8/CFC read-only scan remains the only active
PCI enumeration path. A future ECAM access path requires verified UC MMIO
mapping and resource ownership.

Validation performed:

- MCFG Python reference-model tests: 11 PASS.
- MCFG source-contract and startup/build integration tests: 4 PASS.
- Build manifest audit recognizes the new `kernel-mcfg.o` source/object pair
  and both kernel link invocations.
- Shell syntax and Python compilation: PASS.
- No NASM assembly, native link, QEMU/OVMF boot, or physical hardware test was
  possible in this environment; NASM, QEMU, and OVMF remain unavailable.
- No USB or target SSD was accessed. Paging activation remains disconnected
  from startup.


## Milestone 61 — PCIe ECAM address calculation

Added `kernel/bus/pcie_ecam_address.asm` with the arithmetic-only
`pcie_ecam_calculate_address` entry point. It selects an MCFG allocation by
PCI segment and bus, then computes a physical configuration-space address for
a bounded BDF and dword register offset. It rejects invalid inventory flags or
counts, invalid device/function/register values, malformed allocation base or
bus bounds, reserved-field corruption, and physical-end/address overflow. The
new source/object pair is included in both kernel link commands. It is not
called by startup and never maps or dereferences an ECAM address.

Validation performed:

- `make check-audit`: PASS.
- `make check-boot`: PASS.
- `make check-build-transaction`: PASS (8 tests).
- `make check-firmware`: PASS; MCFG tests 15 PASS and ECAM address tests 13 PASS.
- `make check-memory`: PASS.
- `tools/test_ci_workflow.py`: 7 PASS.
- `tools/check_build_manifest.py`: PASS; 25 NASM source/object pairs audited,
  each kernel object linked into both required outputs.
- `git diff --check` and shell syntax: PASS.
- Aggregate `make check` was attempted but exceeded the command execution
  window while running the transactional-build tests. The transaction target
  passes when run independently.
- Native build remains BLOCKED: NASM is absent. `ld.lld` and `lld-link` are
  present. QEMU and OVMF are absent, so no VM boot occurred. A direct attempt to
  retrieve the official NASM source archive was unsuccessful in this runtime;
  no host packages were installed.
- No USB or target SSD was accessed. Paging activation remains disconnected
  from startup.


## Milestone 63 host validation boundary

The Milestone 63 UC aperture-policy work adds only read-only NASM source and
Python reference/source-contract tests. The tests do not execute the assembly.
The native build must still be run with NASM, followed by artifact/link audits
and QEMU/OVMF boot validation, before treating any of the new assembly paths as
executable or hardware-safe. No ECAM mapping or device access is enabled.


## Milestone 100 — read-only GitHub publication readiness

Added `tools/check_publish_readiness.py` and the `make publish-preflight`
target. The checker verifies that the current checkout is on a named branch,
HEAD resolves to a commit, the worktree is clean, the native-validation
workflow exists and is tracked, and `origin` has exactly one fetch URL and
one push URL that identify the same GitHub repository. HTTPS, SCP-style SSH,
and `ssh://git@github.com/owner/repository.git` forms are recognized. Local
bundle paths, other hosts, ambiguous multiple URLs, mismatched fetch/push
destinations, and URL-embedded credentials are rejected.

The report intentionally never includes raw remote URLs. The command does not
contact GitHub, test authentication, change Git configuration, create commits,
or push. Ten tests use temporary local repositories and synthetic remote
configuration to cover positive and negative cases.

On the M100 working checkout, `origin` still names a local M98 bundle, so the
preflight correctly reports NOT READY. This is not a GitHub workflow run.
The hosted runner must still be connected to the actual GitHub repository
before native NASM assembly, LLD linking, relocation inspection, or
QEMU/OVMF boot can be established. No hardware or AP startup validation is
claimed.


## Milestone 101 — optional read-only GitHub remote access probe

Extended the publication-readiness checker with `--check-remote` and added
`make publish-preflight-remote`. The default `make publish-preflight` remains
strictly offline. The opt-in probe first requires a valid, matching GitHub
fetch/push URL, then executes `git ls-remote --heads` with a bounded timeout,
`GIT_TERMINAL_PROMPT=0`, SSH batch mode, and suppressed subprocess stderr.

The report records whether read access was checked, whether the remote was
reachable, and how many branch refs were returned. Errors are generic and do
not include the raw remote URL or stderr. A successful probe confirms only
read access; it does not test write permission or publish anything. The
current local-bundle origin is rejected before any network probe is attempted.

Focused coverage includes successful access, access failure, timeout,
credential/error redaction, SSH batch mode, explicit opt-in behavior, and
ensuring invalid origins never trigger network access.


## Milestone 102 — conservative exact-ref publication plan

Added `tools/create_publish_plan.py` and `make publish-plan`. The opt-in
planner requires a clean checkout on a `work/milestone-N-name` branch, a local
milestone tag that resolves to the current HEAD commit, and exactly one matching
GitHub fetch/push origin. It queries only the intended branch and tag with a
bounded read-only `git ls-remote --refs` request.

If both refs are missing, the report proposes exactly the branch and tag
refspecs needed. If one ref already matches, only the missing ref is proposed;
if both already match, no command is proposed. A remote branch at a different
commit or a milestone tag with a different tag object blocks the plan. The
planner never proposes force updates, wildcard refspecs, bulk tag operations,
or tag replacement.

The proposed `git push --porcelain --no-follow-tags origin ...` argv is for
human review only. The tool never runs it, never tests write permission, and
never changes remote configuration or local refs. Invalid/local-bundle origins,
dirty trees, missing tags, malformed remote ref output, and timeouts fail
closed before any plan is emitted. On the current local-bundle checkout, the
planner stops before network access; no GitHub workflow, native build, or
virtual boot is claimed.


## Milestone 103 — atomic create-only publication plan

Hardened `tools/create_publish_plan.py` so its human-reviewed branch/tag push
command is a single `git push --atomic` transaction. For each ref that was
absent during the read-only `git ls-remote` probe, the command includes an
exact empty expected-value lease (`--force-with-lease=<full-ref>:`). This is a
create-only compare-and-swap guard: if another actor creates the branch or tag
between planning and execution, the reviewed command is rejected rather than
silently fast-forwarding a newly created ancestor branch or replacing a tag.
The atomic push prevents a successful ref update from being left partially
published when another target ref conflicts. The planner still never executes
the command or checks write permission.

Added local bare-repository integration tests that execute the proposed argv
against an isolated temporary Git remote. They verify successful two-ref
creation on an empty remote, rejection when an ancestor branch appears after
the probe, and atomic rollback when a conflicting tag appears after the probe.
These tests exercise Git's real lease and atomic-push behavior without any
external network or repository credentials.


## Milestone 170 — two-page mapping in an inactive root

Extended the inactive-root construction smoke to claim one contiguous
two-page `PAGE_OWNER_GENERIC` extent, commit two adjacent 4-KiB leaves, and
register both pages as one address-space ledger range. The first leaf uses
the full commit backend to create the required intermediate tables. The
second plan verifies that the parent chain already exists and uses the
existing zero-table 4-KiB commit path. The lifecycle verifier checks both
pages independently before publishing a single two-page ledger record.

The startup smoke independently walks both leaves and checks their exact
physical translations, supervisor-RW/NX permissions, 4-KiB size, and
non-global/PAT-index-zero state. It then refreshes the page-access registry at
the final allocator generation, registering the root, both data pages, and
all child tables only after their active identity aliases and WB properties
are re-verified. A failure before any commit can release the complete extent;
after a leaf is published, its reachable data/table pages remain owned.

GitHub Actions run #674 (run ID `48912240051`) passed on implementation
commit `19321e219884a49f338a16aad416d2b7bcc932d9`. All source/ABI/build
audits, boot/artifact and transactional-build tests, firmware and memory
reference tests, native NASM assembly/link, OVMF/QEMU startup with the
two-page progress marker, NMI delivery, machine-check delivery,
double-fault/IST1 delivery, and final CI outcome enforcement succeeded.

M170 remains a construction-only step. It does not populate the complete
kernel/boot/direct-map address space, run the full post-registration alias
guard scan or build/seal pipeline, activate the root, switch CR3, invalidate
TLBs, or start APs. Physical-hardware and SMP activation validation remain
outstanding.

## Milestone 171 — two-page inactive-root unmap and child-table reclamation

M171 extends the M170 two-page inactive-root construction smoke through two
checked unmap operations. The first removes the lower leaf while retaining
the adjacent sibling, trims the mapping ledger to one page, and reclaims no
intermediate tables. The second removes the last leaf, empties the ledger, and
reclaims exactly `PAGING_INFO.level_count - 1` child-table pages through the
allocator-backed LIFO release journal. The root and both
`PAGE_OWNER_GENERIC` data pages remain owned; the final page-access registry
is refreshed at the allocator's current generation.

The active-root writable-alias verifier accepts 4-KiB, 2-MiB, and 1-GiB
leaves only when an independent walk proves the exact table-frame translation
and effective present/supervisor/writable permissions. The target mapping
being unmapped remains a verified 4-KiB non-global leaf. The runtime path does
not switch CR3, invalidate TLB entries, or activate the target root.

GitHub Actions run #719 (run ID `48914668081`) passed the M171 runtime path,
including native NASM assembly/link, OVMF/QEMU startup and ordered M171
progress markers, NMI, machine-check, double-fault/IST1, and final required
outcome enforcement. That run used implementation commit
`81435b8c8ad29326d11a9f00d4c7e0897dac113c`; final documentation-inclusive
validation passed in GitHub Actions run #737 (run ID `48914977303`) on commit
`93621c730670e124dfbd52bc29f21f1e6ed93417`.

M171 remains a narrow BSP-only construction/lifecycle smoke. The complete
kernel/boot/direct-map build and seal pipeline, AP startup, SMP-safe page-table
reclamation, activation, TLB/PCID lifecycle, and physical-hardware validation
remain outstanding.


## Milestone 172 — three-page inactive-root ledger split and reclamation

M172 extends the verified inactive-root map/unmap smoke to three contiguous
4-KiB pages. Removing the interior page splits one three-page lifecycle row
into two sorted one-page rows. Independent page walks verify the removed
middle translation is absent while both outer translations remain exact. A
second unmap removes the left row without reclaiming shared intermediate
tables; the third removes the last row and reclaims exactly
`PAGING_INFO.level_count - 1` child-table pages through the allocator-backed
LIFO release journal.

The address-space generation advances from 2 after registration to 3, 4, and
5 after the three successful unmaps. The inactive root and all three
`PAGE_OWNER_GENERIC` data pages remain owned, the mapping ledger becomes empty,
and the page-access registry is refreshed to the allocator's final generation.
The smoke does not switch CR3, invalidate TLBs, release data pages, activate
the target root, or start APs. It does not establish activation readiness.


The M172 implementation passed GitHub Actions run #773 (run ID `48917302435`) on commit `e88e3d9b9f59cd3d24f38d52cc9773f1a433630d`. The run passed source/ABI audits, host reference tests, native NASM assembly/link, OVMF/QEMU startup with the required three-page marker, NMI and machine-check delivery, double-fault/IST1 delivery, and final validation-outcome enforcement.


## Milestone 173 — disjoint inactive-root mapping ranges

M173 extends the inactive-root startup smoke to four allocator-owned physical
pages mapped into two non-overlapping two-page virtual ranges separated by one
unmapped page. The two ranges are registered independently and must appear as
two sorted ledger rows. Independent walks verify all four translations and the
unmapped virtual hole. The first range is removed page-by-page while the second
remains mapped and independently verifiable; only after both pages in the
second range are removed may the ledger become empty and the shared child-table
chain be reclaimed through the allocator-backed LIFO journal.

The inactive root and all four caller-owned data pages remain allocated. The
page-access registry is refreshed to the allocator's final generation. No CR3
switch, TLB invalidation, data-page release, activation, or AP startup occurs.


The M173 implementation passed GitHub Actions run #789 (run ID `48918647297`) on commit `1279d88b2c473d99d8e306f0cf5466ea5615f583`. The run passed source/ABI/build-manifest audits, boot and artifact regressions, transactional build tests, ACPI/PCIe/AML/UEFI inventory tests, allocator/paging/address-space reference tests, native NASM assembly/link, OVMF/QEMU startup with the disjoint-range markers, NMI vector 2, machine-check vector 18, double-fault vector 8 via IST1, and final validation-outcome enforcement.


## Milestone 174 — allocator-RAM direct-map installation in an inactive root

M174 connects the direct-map installer to startup after the M173 inactive-root
mapping/unmapping smoke. It builds the allocator-RAM map only in the private
inactive root, using 2-MiB leaves for aligned interiors and 4-KiB leaves at
extent boundaries. Every committed leaf is independently walked and checked
for exact physical translation, leaf size, supervisor writable/NX permissions,
PAT index zero, and Global=0.

The allocator table-page journal is bounded by the 256-entry owner ledger.
Preflight checks estimated table pages against free pages, owner slots, journal
capacity, and the final page-access registry capacity before the first commit.
A dedicated allocator-ledger validator recognizes newly allocated page tables
without weakening the page-access-backed callback used by root inventory and
address-space lifecycle paths. Writable active-root identity aliases and
effective-WB policy are verified before page-table pages are touched.

After every installer attempt, startup rebases the active-root page-access
registry to the current allocator generation and registers the inactive root,
the four retained M173 data pages, and all still-owned table pages. The final
registry count and generation are checked. A failed reconciliation invalidates
the registry and marks the installer failed. The direct-map leaves are not
registered in the active-root access registry or per-root mapping ledger, so
the new root is not activation-ready. No CR3 switch or TLB invalidation occurs.

Validation: PR run #48921362494 and push run #48921359646 passed on head
`3da839c81ba12787bbabd64421a1c251bbe034c9`, including all host/source/ABI
checks, NASM assembly/link, QEMU/OVMF boot with the installer/access-registry
marker, NMI, machine-check, double-fault/IST1, and final outcome enforcement.
M174 was merged to `main` at `4354886e976cd8b840749ed6ae3f01c9ec244045`.
Physical hardware and future activation remain unvalidated.


## Milestone 175 — complete boot-continuity address-space build in an inactive root

M175 invokes `address_space_build_inactive` during startup after the M173
inactive-root mapping/unmapping smoke. The builder installs the M174
allocator-RAM direct map and then the boot-continuity identity map in the same
private inactive root. The boot map covers page-separated kernel sections,
boot-info, the retained UEFI memory-map buffer, ACPI Reclaim/NVS, and the GOP
framebuffer, preserving W^X permissions and WB/PAT0 versus UC/PAT3 cache policy.

A composite owner callback validates allocator-owned M173 pages against the
allocator owner ledger and boot-continuity pages against the exact planned boot
ranges and original flags. The existing root-inventory table-owner callback
remains unchanged and lock-independent during lifecycle-ledger prevalidation.
The builder registers every boot-continuity extent in the sorted
`PAGING_SPACE_INFO` ledger, splitting large extents at the per-record limit.
It preflights the shared table allocation journal and final page-access
registry capacity before the boot-map commits.

After each build attempt, startup refreshes and verifies the active-root
page-access registry for the inactive root, retained M173 data pages, and all
still-owned page-table pages. The build seal checks both installers' accounting,
re-walks all boot-continuity translations and permissions/cache selectors, and
records the sealed build generation. The QEMU success marker confirms the
direct map and boot-continuity mappings were installed, ledger-registered, and
sealed in the private inactive root, with the page-access registry verified and
the candidate root not activated.

Validation: PR run #48930577909 and push run #48930394877 passed all 17 native
workflow steps on head `ef8588c4b39fb5bf349741074125947d6edabec9`, including
source/ABI/host regressions, NASM assembly/link, QEMU/OVMF boot, NMI vector 2,
machine-check vector 18, double-fault vector 8 via IST1, artifact validation,
and final outcome enforcement. M175 was merged to `main` at
`c53b4a5bf49bb0b4bef2d50f31b8769cd385866b`.

The candidate root remains inactive and is not activation-ready: the generic
lifecycle ledger does not model allocator-RAM direct-map leaves, and the
separate transition-readiness/activation gate is not called. No CR3/TLB
transition, AP startup, or physical-hardware qualification is claimed.


## Milestone 192 — AP startup resource mapping and initialization

The M192 implementation connects the AP mapping transaction and initializer
to BSP startup before the private kernel root is sealed. It maps the first
enabled AP's stack and CPU-local extents page-by-page, independently verifies
each target-root translation, publishes the lifecycle ledger and stack guard,
refreshes the page-access registry after page-table allocations, and
zero-initializes both extents through verified active-root aliases. The QEMU
gate requires the mapped APIC ID to match the reservation and later INIT
target. The target root remains inactive during mapping and initialization;
no mailbox, SIPI, AP entry, or online admission is included.

M191's merged PR #96 native workflow run
https://github.com/Aurum15-gif/Project-Assembly/actions/runs/49229247300
passed all required steps, including source/ABI audits, host regression groups,
NASM assembly/link, normal QEMU/OVMF boot, NMI, machine-check, double-fault/IST1
delivery, artifact collection, and final outcome enforcement. M192 validation
is pending its own PR workflow. Physical-hardware qualification has not been
performed.
