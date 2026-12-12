# Inactive address-space activation readiness

Milestone 38 adds an explicit finalization gate for a fully constructed
replacement kernel address space. The gate produces an
`ADDRESS_SPACE_ACTIVATION_REPORT` and seals the existing `PAGING_SPACE_INFO`
ledger. It does **not** load CR3, modify CR0/CR4/EFER, execute `INVLPG`, issue an
INVPCID operation, or otherwise change active paging state.

## Current startup integration — M176

Startup invokes `address_space_build_prepare_activation` immediately after
M175's successful inactive-root build and `address_space_build_seal`. The
readiness routine captures a fresh 144-byte BSP transition record and calls
the generation-sealed aggregate precondition verifier. That verifier rechecks
the active/candidate paging pair, allocator and installer identities,
generation stability across its unlocked audits, live CPU paging/cache state,
the continuation/stack ranges, GDT/IDT/TSS/IST state, and the composed fatal
exception path.

Only after those checks succeed does the routine seal the existing
`PAGING_SPACE_INFO` ledger for activation and publish the valid/ready report.
Startup independently checks the exact report flags, no-error status, root
physical address, address-space generation, allocator generation, activation
generation, required PCID-0 flush value, and corresponding sealed/flush-required
paging-space flags. The failure path prints report and stage diagnostics and
halts; the success marker is emitted only when all checks agree.

The gate is a metadata/readiness operation. It does not call
`paging_space_activate`, write CR3, execute INVLPG/INVPCID, enable interrupts,
or launch APs. The candidate root remains inactive. A future activation must
perform a flushing CR3 load with PCID 0 and implement the separate transition
protocol.

M176 validation: GitHub Actions run #1096 (run ID `48997775468`) passed all
required native workflow outcomes on commit
`c96886836922f4a317d43e54ca0eb538d0ee32ec`, including native assembly/link,
OVMF/QEMU boot through the readiness marker, NMI, machine-check,
double-fault/IST1 delivery, and final outcome enforcement.

## CR3 activation backend — M179

`paging_root_set_activate_kernel_root(RDI=root set, RSI=kernel root PA,
RDX=expected root-set generation, RCX=PAGING_SPACE_INFO *)` performs the BSP
firmware-to-kernel handoff. Startup calls it once at `kernel_idle`, after
ACPI/PCI parsing and framebuffer drawing, because those touch firmware memory
the kernel root does not map.

1. Run the read-only `paging_root_set_prepare_kernel_activation` preflight.
2. Require IF=0 and acquire the shared mutation lock; revalidate the root set,
   SMP mutation policy, and the exact expected generation.
3. Require the candidate space to be VALID|SEALED|TLB_FLUSH_REQUIRED with PCID 0
   and the same root, and locate the unique inactive candidate descriptor.
4. `mov cr3` with the bare root PA (PCID 0, bit 63 clear). If CR4.PGE was set,
   toggle it 1->0->1; the 1->0 transition invalidates global entries. If PGE
   was already clear, the CR3 reload has flushed all entries and PGE is untouched.
5. Read CR3 back; it must name the kernel root with PCID 0.
6. Publish: slot zero becomes VALID|INACTIVE, the candidate becomes
   VALID|ACTIVE|KERNEL_COVERED, the root-set generation advances, and the space
   becomes VALID|SEALED|EVER_ACTIVATED with `activation_generation` incremented.
7. `paging_root_set_validate_locked` (including the live-CR3 identity check)
   must pass before the lock is released.

A failure before step 4 changes nothing. A failure after step 4 returns
`PAGING_ROOT_SET_STATUS_STATE` with the CPU already on the kernel root; startup
prints the status and halts. After the switch only kernel-root mappings may be
touched: the kernel image, stacks, descriptor tables, the fault path, and
allocator RAM through the high-half direct map. The identity-based page-table
resolvers must not be used to walk kernel-root tables afterwards.

QEMU/OVMF validation: the boot reaches the handoff marker and idle loop, an
independent QEMU monitor read of CR3 matches the kernel-reported root, and NMI,
machine-check, and double-fault (IST1) delivery succeed after the switch.

## Post-activation self-walk — M180

The identity-based resolvers cannot reach kernel-root table pages after the
handoff. `direct_map_resolve_table(RDI=table PA, RSI=DIRECT_MAP_RESOLVER_CONTEXT *)`
returns the upper-half direct-map alias instead, and refuses unless the direct
map installation completed cleanly, its plan is WB-verified, and the live CR3
equals the installed root. Startup uses it with `paging_walk_virtual` to verify
kernel code (identity, RX), the live stack (identity, RW+NX), and the root
table's own alias (RW+NX, translating back to the root page).

## Preconditions checked

1. `ADDRESS_SPACE_BUILD_INFO` must show successful direct-map installation,
   boot-continuity installation, mapping-ledger registration, and the prior
   mapping/permission seal.
2. The candidate `PAGING_INFO` root must match the build and mapping-ledger
   records, and must differ from the currently active root.
3. The paging-space record must be valid, not previously sealed or activated,
   use PCID 0, and carry `PAGING_SPACE_FLAG_TLB_FLUSH_REQUIRED`.
4. Both installers must reference the same initialized page allocator. The
   allocator's free/owned/total page counters and range/owner storage bounds
   are checked. Its live generation must equal the generation recorded by the
   boot-map installer and the previous build seal; the direct-map generation
   may not be newer than the live allocator generation.
5. Boot-continuity translations and their expected permissions/cache selector
   bits are walked again immediately before the paging-space seal.

## Finalization and report

After the existing build, allocator, installer, and boot-mapping checks,
`address_space_build_prepare_activation` captures a fresh 144-byte
`BSP_TRANSITION_STATE` on its aligned local stack frame and calls
`address_space_build_verify_transition_preconditions`. The aggregate verifier
checks IF=0, descriptor/IST state, active/candidate root separation, transition
range permissions and effective-WB cache state, root inventory, allocator and
installer identities, and generation stability across its unlocked range walk.
Any capture or verifier error is copied into the activation report and READY is
cleared.

Only after that read-only gate succeeds does
`address_space_build_prepare_activation` call
`paging_space_seal_for_activation`. That API rechecks the live active-root
snapshot under the shared paging-space serialization lock, validates page-table
ownership and the complete mapping ledger, and seals the record while keeping
PCID 0's TLB-flush-required policy.

The report records the candidate physical root, mapping-space generation,
allocator generation, activation-generation counter, PCID (zero), and the
required future CR3 policy. A future activation backend must perform a
PCID-0-flushing CR3 load; when PCIDE is enabled, it must not use the CR3
no-flush bit. The report means only that the software preconditions passed;
it is not proof that a hardware activation is safe. The activation-readiness
routine currently seals metadata only; a concrete CR3 backend, runtime
transition test, and target-hardware qualification remain outstanding.

## Failure behavior

Any failed precondition returns an explicit error and does not report READY.
If the paging-space sealing API has already sealed the record and a subsequent
stability check fails, the address space remains sealed but is not reported as
ready; it must not be activated and should be discarded with its metadata.

## Current validation boundary

Source/ABI regression checks cover the 144-byte transition-state ABI,
activation-call ordering, stack-frame alignment, fail-closed error propagation,
and the absence of CR3/TLB/descriptor mutations. M175 branch head
`ef8588c4b39fb5bf349741074125947d6edabec9` passed PR run
[#48930577909](https://github.com/Aurum15-gif/Project-Assembly/actions/runs/48930577909)
and push run
[#48930394877](https://github.com/Aurum15-gif/Project-Assembly/actions/runs/48930394877),
including native assembly/link, QEMU/OVMF build and seal, and NMI/MCE/double
fault delivery. M175 was merged to `main` at
`c53b4a5bf49bb0b4bef2d50f31b8769cd385866b`. The separate
`address_space_build_prepare_activation` gate itself remains uncalled by
startup; no candidate-root CR3 transition or physical-hardware activation has
been performed.

## Runtime integration boundary

Milestone 146 introduced the standalone read-only BSP continuation-state capture API. Milestone 149 extends its ABI to 144 bytes, adding CR0/CR3/CR4, IA32_EFER, IA32_FS_BASE, IA32_GS_BASE, and IA32_KERNEL_GS_BASE captures. M159 consumes it from `address_space_build_prepare_activation` when that opt-in API is explicitly called; startup still does not call the activation gate. Capture remains read-only and does not activate a candidate root. ABI details are in `docs/TRANSITION_STATE_CAPTURE.md`.


Milestone 147 adds a read-only candidate-root verifier for the captured RIP, return-address slot, and full GDTR/IDTR storage extents. It checks identity translations, supervisor/W^X policy, 4-KiB leaves, WB/PAT0 state, and active-root separation. M159's aggregate activation precondition gate now invokes it transitively through the descriptor-state audit when an explicit caller invokes `address_space_build_prepare_activation`; startup still does not call the READY gate, and no CR3 switch is authorized.


Milestone 148 adds a standalone descriptor-content auditor for the active GDT,
TSS, exception stacks, all 256 IDT gates, and handler code targets. It expects
the TSS descriptor's hardware-busy type after LTR, and validates all 16-KiB
RSP0/IST stack extents. It is read-only and is now invoked transitively by the
M159 aggregate gate inside `address_space_build_prepare_activation`; it is not
called by startup or exercised by the ordinary QEMU boot path.

Milestone 145 adds the bounded source audit in `docs/ADDRESS_SPACE_TRANSITION_AUDIT.md`. It inventories the immediate BSP identity-map footprint and explicitly lists resources that are not included. Passing that audit does not authorize a CR3 transition; the runtime gates below remain mandatory.


M175 changes the startup build path: the current kernel entry invokes
`address_space_build_inactive`, installs both allocator-RAM direct-map and
boot-continuity mappings in the private candidate root, registers the
boot-continuity ranges in the per-root lifecycle ledger, refreshes the active
page-access registry, and calls `address_space_build_seal`. The active UEFI
paging root remains in use. Startup still does not call
`address_space_build_prepare_activation` or
`paging_space_seal_for_activation`, and there is no CR3 activation backend.
The separate transition audit must still prove continuity for the live
instruction pointer, stack, descriptors, interrupt state, and all memory/device
accesses before any root switch can be considered.


Milestone 150 adds a read-only CPU-mode and segment-base verifier that revalidates
the captured CR0/CR3/CR4/EFER against the active paging context, enforces the
current four/five-level, NXE, PAE, WP, PCID-0 and no-flush policies, and checks
nonzero FS/GS/KERNEL_GS bases against the inactive candidate. M148's standalone
descriptor audit now composes it. M159's aggregate transition-precondition gate
invokes the composed audit as part of activation READY when an explicit caller
runs `address_space_build_prepare_activation`. Startup and the normal QEMU boot
do not call that gate.


Milestone 150 adds a read-only CPU mode and segment-base verifier. It compares
the 144-byte snapshot with the fresh active paging context, enforces the current
long-mode/NXE/PCID-0 policy and candidate-root separation, and verifies nonzero
FS/GS/KERNEL_GS bases as supervisor NX data anchors. The base check accepts
4-KiB/2-MiB/1-GiB leaves with leaf-specific PAT handling. M148's descriptor
auditor composes M150, and M159's activation precondition gate invokes the
composed audit when explicitly called. Neither is called during startup or the
ordinary QEMU boot.


## M151 live PAT/MTRR and effective-WB continuity check

Before each candidate-root range walk, the shared range verifier requires
IF=0 and calls `cache_policy_verify_live_snapshot` using the retained
`CACHE_POLICY_INFO` record from the direct-map install context. That routine re-reads IA32_PAT,
IA32_MTRRCAP, IA32_MTRR_DEF_TYPE, all enabled fixed MTRRs, and every variable
MTRR base/mask pair. It validates the snapshot against the normalized range
records and the captured CR0 paging/cache-mode bits.

The shared range walker now requires a cache-policy record and calls
`cache_policy_range_is_wb` for each touched 4-KiB physical page after verifying
identity translation, permissions, and the leaf PAT selector. Thus the
captured RIP, stack probe, GDT/IDT storage, TSS, all RSP0/IST stacks, IDT handler
pages, and nonzero FS/GS base anchors must also resolve to effective WB under
MTRR plus PAT[0]. 2-MiB/1-GiB leaves are checked at 4-KiB subpage increments.

This is a per-range point-in-time BSP software audit; MTRRs are not locked
while the individual page walk is running. It does not mask NMI/MCE, lock
MTRRs, coordinate
APs, prevent later firmware/SMM changes, or prove cache-policy consistency on
other processors. M159 invokes these cache checks through the aggregate
precondition gate immediately before the paging-space seal when activation
readiness is explicitly requested. Startup does not call the gate and no CR3
switch occurs. Cache/PAT/MTRR, CR, page-table, and TLB state remain unchanged.


Milestone 152 adds an opt-in `address_space_build_verify_fault_path` audit.
It composes M148's full descriptor/IST checks and verifies the common exception
entry, fatal dispatcher, bounded COM1 serial writer, fatal message, diagnostic
slots, and serial-ready state as candidate-root mappings. Their linker-section
permissions are checked through the M151 cache-aware transition range walker.

This does not establish general NMI/MCE recovery. The current dispatcher is
fatal and non-returning; IF=0 does not mask NMI or machine check, and MCG_STATUS
or machine-check banks are not decoded. The verifier is not called by startup
or activation READY, and the ordinary QEMU boot does not inject NMI/DF/MCE.


Milestone 153 adds a separate QEMU NMI delivery test after the normal OVMF boot
reaches READY. The test injects an NMI through QEMU's HMP monitor and requires
the vector-2-specific serial marker followed by the common fatal halt marker,
with the emulator remaining active in its HLT loop. The candidate-root fault
verifier now includes the vector-2 diagnostic string mapping. This covers
emulated NMI delivery only; double fault, machine check, NMI nesting, and
physical-hardware behavior remain untested. Normal startup and activation
readiness remain unchanged.


Milestone 154 adds a separate QEMU machine-check delivery run after the ordinary
OVMF boot reaches READY. The HMP mce command injects a synthetic uncorrected
event into the bootstrap CPU. The serial test requires the vector-18 marker,
then the common fatal halt marker, and an emulator that remains active in the
HLT loop. The candidate-root fault-path verifier includes the new diagnostic
string mapping. This tests QEMU-emulated MCE delivery through IST3 only; it
does not test physical machine-check behavior, bank decoding, recovery, APs,
or CR3 activation. Normal startup does not enable MCE or write CR4/MSRs.


Milestone 155 integrates the generation-sealed aggregate transition
precondition verifier with the current M153/M154 branch. The standalone routine
snapshots build-seal, paging-space/ledger, allocator, root-set, install-result,
paging-context callback, and cache-policy metadata under the shared global
mutation lock, releases the lock for descriptor/range walks and live PAT/MTRR
validation, then reacquires it to reject any changed generation or pointer.
It also performs final paging-pair/cache freshness checks after lock release.

The verifier remains opt-in and is not called by startup, address-space build
seal, activation READY, or the separate QEMU NMI/MCE/double-fault delivery gates. It requires
IF clear but makes no CR/MSR, page-table, TLB, descriptor-register, or CR3
changes. It is a BSP software metadata-consistency check, not an SMP lock/epoch
protocol and not a physical transition test.


The NMI/MCE and double-fault delivery tests now run after the M175
inactive address-space build/seal success marker and normal kernel readiness.
They validate QEMU-emulated exception delivery only; they do not execute the
separate transition-readiness gate or switch the candidate root into CR3.



Milestone 157 adds an isolated QEMU/GDB double-fault test. After ordinary OVMF
boot reaches READY, a private QMP socket pauses the single-vCPU test VM and GDB
redirects the BSP RIP to a test-only trigger. The test arms a one-shot NMI return
flag, injects an NMI through QMP to wake the halted BSP, and resumes the VM. The
armed NMI handler clears the flag before returning to the original valid stack;
the trigger then sets a non-canonical RSP and executes PUSH. The resulting #SS
cannot be stacked on that RSP and escalates to #DF, which must enter through IST1.
CI requires the vector-8 marker, the common fatal marker, and emulator liveness
in the HLT loop.

The one-shot return exists only for the private test and only while its flag is
armed; the default zero-initialized flag leaves ordinary NMI handling fatal.
The test changes no production startup behavior and no CR3/page-table state.
This is emulator validation, not physical-hardware qualification or recovery.



## M159 aggregate transition-precondition gate at activation readiness

M159 integrates `address_space_build_verify_transition_preconditions` into
`address_space_build_prepare_activation`. Immediately before
`paging_space_seal_for_activation`, the routine captures a fresh
`BSP_TRANSITION_STATE` into a 144-byte aligned local stack buffer, then calls
the aggregate verifier with the existing build context and snapshot. The
aggregate gate performs the generation-sealed root/allocator/installer/
callback/cache checks and invokes the full M152 fatal exception-path audit.
That audit composes the descriptor, CPU-mode, transition-range, PAT/MTRR,
stack and handler-target checks, then verifies candidate-root mappings for
`isr_common`, the fatal dispatcher, bounded serial writer, vector-specific
diagnostic strings, writable diagnostic slots, and serial-ready state. The shared mutation lock is released
for the longer mapping verification and reacquired for stale-generation checks.

A capture failure maps to the input error. Any aggregate-verifier error is
propagated unchanged to both the activation report and build record, with READY
cleared. The existing paging-space seal then revalidates the active-root pair,
page-table ownership, and mapping ledger before publishing readiness.

This makes the final readiness API stricter when explicitly called, but does not
wire it into normal startup. It does not load CR3, write CR0/CR4/EFER or MSRs,
change descriptor registers, modify page tables, invalidate TLB entries, or
activate the candidate root. The final report still describes software
preconditions only; a later CR3 backend must perform its own transition protocol.


## M160 fatal exception-path continuity at activation readiness

M160 changes the aggregate transition-precondition verifier to call
`address_space_build_verify_fault_path` rather than calling the descriptor-state
auditor directly. The fault-path routine composes the descriptor/CPU-mode/IST
audit, then checks that the candidate root maps the shared exception entry,
fatal dispatcher, bounded COM1 writer, fatal/NMI/MCE/double-fault diagnostic
strings, writable diagnostic slots, and serial-ready byte with the required
supervisor permissions and effective-WB cache policy.

The aggregate verifier still runs immediately before the paging-space seal.
Any exception-path mapping failure propagates through the activation report and
prevents READY. The change does not call activation from startup, enable
interrupts, modify the IDT/TSS, change page tables, invalidate TLB state, or
load CR3. It proves only that emergency dependencies are present in the
candidate when the opt-in readiness function is called; it is not a live root
switch or a recoverable exception design.

M160 integration validation: GitHub Actions run #539 (run ID 48895441477)
passed all 18 workflow steps. The aggregate precondition path now calls
`address_space_build_verify_fault_path`, which includes the descriptor/IST
audit and the fatal exception dependency mappings. The function remains
opt-in and is not executed by normal startup; no candidate-root transition
or CR3 activation is claimed.


## M177 final direct-map verification

M177 closes the gap between install-time direct-map verification and the
later activation-readiness boundary. The builder re-walks every planned
allocator-RAM leaf during the final build seal and repeats the walk immediately
before the aggregate transition precondition audit. The walk validates the
4-KiB prefix/suffix and 2-MiB aligned interior independently, including exact
translation, supervisor RW/NX, PAT index zero, Global=0, and a fresh effective
WB proof for every physical extent.

This is a read-only verification of the candidate's existing page tables. It
does not register the large direct-map leaves in the 4-KiB-only lifecycle
ledger, issue a CR3 load, invalidate TLBs, or authorize activation.


## M178 kernel-active root inventory preflight

After the M176 readiness report has been checked, startup performs a second,
read-only preflight through `paging_root_set_prepare_kernel_activation`. It
verifies that the sealed inventory can identify the candidate as a kernel-owned
root while preserving exactly one active descriptor. The validator and alias
guard now accept a kernel-covered active descriptor at any registered slot;
the original firmware descriptor remains in the inventory as inactive after a
future handoff.

This is only an inventory compatibility and eligibility check. The serial
marker explicitly states that the firmware root remains active. M178 does not
write CR3, toggle CR4.PGE, flush TLB entries, or mark the candidate active.


## M179 BSP kernel-root CR3 handoff

M179 adds the first production-path address-space transition through
`paging_root_set_activate_kernel_root`. At `kernel_idle`, after firmware-backed
ACPI/PCI discovery and framebuffer work are complete, the BSP reruns the M178
preflight, requires IF=0, acquires the shared mutation lock, and revalidates the
root set, SMP mutation policy, expected generation, candidate root, and sealed
PCID-0 lifecycle metadata.

The routine loads CR3 with the bare candidate root physical address (PCID 0,
no-flush bit clear). If CR4.PGE was enabled, it toggles PGE 1->0->1; the
1->0 transition flushes global translations. If PGE was already clear, the
CR3 reload flushes all entries and PGE is not modified. The routine reads CR3
back, publishes the firmware descriptor as inactive and the kernel descriptor
as active/kernel-covered, advances root-set and activation generations, then
requires full root-set metadata validation against live CR3 before releasing
the lock. A post-switch failure is terminal: callers must halt, not resume
firmware-root execution.

## M180 post-activation kernel-root self-walk

Immediately after handoff, startup uses `direct_map_resolve_table` to walk the
live kernel root from inside itself. The resolver is read-only and only returns
a high-half direct-map alias for table pages within the verified allocator-RAM
plan when the live CR3 matches the installed kernel root. The walk checks the
kernel idle code (identity RX), current stack (identity RW/NX), and the root
table's high-half direct-map alias (RW/NX, translating back to the root PA).

## M181 former firmware-root and null-page checks

Startup then requires the former firmware root's old identity virtual address
and virtual address zero to return `PAGING_ERROR_NOT_PRESENT` in the live
kernel root. This proves those two aliases are absent; it does not prove that
every former firmware page-table page is inaccessible through every possible
alias.

## Post-handoff scope boundary

The transition is BSP-only. AP startup, SMP TLB shootdown, PCID>0, general
device-MMIO activation, and physical-hardware qualification remain disabled.
Allocator-RAM direct-map leaves are not represented in the generic 4-KiB
lifecycle ledger, so its unmap backend does not support those large leaves.
The root inventory's existing firmware-identity table resolvers have not yet
been migrated to a post-handoff resolver set for future alias-guard scans;
no alias-guard scan or page-table mutation is performed after the handoff in
this milestone. Future root mutations must first provide resolvers that remain
valid in the kernel root for every retained root descriptor. The concrete
coverage blocker and required full-tree manifest/aperture/scan sequence are
documented in `docs/POST_HANDOFF_ROOT_RESOLVER_DESIGN.md` (M182); that design
is not yet implemented and does not change the mutation-disabled boundary.
