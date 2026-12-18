# Address-space transition continuity audit — Milestone 145

## Scope and result

This audit identifies the resources the BSP must be able to access immediately
after a future switch from the inherited UEFI page-table root to the prepared
inactive kernel root. It is a bounded source audit, not a hardware activation
proof. It does not enable CR3 loading, TLB invalidation, interrupts, AP startup,
or device-MMIO access.

The current planner has a credible **immediate BSP identity-map footprint** for
the resources enumerated below. That finding is not sufficient to authorize a
switch: there is no transition trampoline/assembly boundary, no runtime
pre-switch translation walk of the actual live RIP/RSP and descriptor state,
and no post-switch recovery path if the new root is incomplete.

## Immediate BSP transition footprint

| Resource | Current source and required coverage | Audit finding |
|---|---|---|
| Current instruction pointer and kernel call targets | Linker-separated header, text, rodata, data and BSS; boot-map planner emits each kernel section | Covered by the kernel image identity ranges, subject to the final inactive-root rewalk |
| Current RSP and return/call stack | `kernel_stack_bottom..kernel_stack_top` in entry BSS | Covered because the kernel data/BSS mapping extends through `__kernel_memory_end` |
| GDT and GDTR | GDT/GDTR live in descriptor module `.data` | Covered by kernel data mapping |
| IDT and IDTR | IDT table in descriptor module BSS; IDTR in `.data`; ISR entry points in `.text` | Covered by kernel data/BSS and text mappings |
| TSS and exception stacks | TSS, RSP0, IST1/2/3 stacks in descriptor module BSS | Covered by kernel data/BSS mapping; descriptor-base and stack-pointer values must remain unchanged across the switch |
| Kernel state and diagnostic buffers | Kernel globals, startup inventories, page allocator records, boot-map records and serial buffers in kernel data/BSS | Covered as kernel image storage; their pointed-to external buffers require separate lifetime/mapping proofs |
| Boot information | One page containing the BootInfo v2 record, read-only/NX | Covered; pointer and page-alignment checks are part of planning |
| Raw UEFI memory map | Rounded page range containing the raw descriptor buffer, read-only/NX | Covered only when the complete rounded range is contained in loader data |
| ACPI tables and firmware structures | Complete ACPI Reclaim and ACPI NVS descriptor ranges, read-only/NX | Covered when the memory inventory is complete and WB policy checks pass |
| GOP framebuffer | Full rounded framebuffer extent with writable/NX and PAT index 3 (PWT+PCD), verified UC | Covered by the special framebuffer path; this is the only planned device aperture |
| COM1 diagnostics | x86 port I/O instructions (`in`/`out`), not an MMIO virtual address | No page mapping is required for the current ring-0 port-I/O path |

The boot-map planner validates the kernel image against BootInfo and the linker
footprint, validates BootInfo and raw memory-map storage against the UEFI
inventory, and emits the above ranges into the inactive root. Its installer
rewalks planned mappings and validates permissions/cache selectors before the
address-space readiness seal.

## M146 live-state snapshot

M146 introduced arch_capture_transition_state; M149 extends its caller-owned
record from 88 to 144 bytes. The current snapshot contains continuation
RIP/RSP, entry RFLAGS, GDTR/IDTR, TR and segment selectors, CR0/CR3/CR4,
IA32_EFER, IA32_FS_BASE, IA32_GS_BASE, and IA32_KERNEL_GS_BASE. It publishes
VALID only after all fields are captured. The exact ABI and limitations are
documented in docs/TRANSITION_STATE_CAPTURE.md.

This remains capture only. It does not interpret PCID/no-flush semantics,
validate the captured paging mode, prove FS/GS base mappings, or participate
in startup. It is not sufficient to authorize a switch.


## M147 candidate-root range verification

M147 adds the standalone
`address_space_build_verify_transition_state` routine. Given a sealed build
and the M146 snapshot, it rewalks the captured RIP, the return-address stack
slot, and complete GDT/IDT storage extents through the candidate root. It
requires identity translations, supervisor permissions, W^X policy, 4-KiB
leaves, WB/PAT0 selector state, and rejects global entries. The candidate root
must remain distinct from the active root.

This closes only the immediate code/stack/table-storage range check. It does
not inspect the descriptor bytes, TSS contents or IST stack extents, verify the
256 IDT gate targets, validate FS/GS MSR bases, or close every external
pointer. The routine is not called from startup or the activation READY path.


## M148 GDT/IDT/TSS content audit

M148 adds `address_space_build_verify_descriptor_state`, which composes the
M147 live-range verifier with read-only checks of the concrete GDT, TSS, all
four TSS stack extents, and all 256 IDT gates and handler targets. The verifier
expects the TSS descriptor's hardware-busy type after `LTR` (0x8B), distinct
from the available type (0x89) written during initialization. It validates
kernel selectors, the fixed 40-byte GDT and 4096-byte IDT layout, TSS reserved
fields and I/O-map base, full 16-KiB RSP0/IST1/2/3 stacks, and the exact IST
assignment of the three catastrophic exception vectors.

This routine is not invoked by startup or the activation READY path. Native
assembly and source-contract tests validate its build and structural policy;
the existing QEMU boot still runs the prior startup path and does not execute
the verifier. This is not a CR3 activation proof.

## M150 CPU-mode and segment-base verifier

M150 adds `address_space_build_verify_cpu_state`. It compares the captured
CR0/CR3/CR4/EFER to the active `PAGING_INFO` after
`paging_space_validate_pair` revalidates the live CPU context, candidate mode,
PCID-0 metadata, and root ownership. It enforces PE/PG/WP, PAE, LME/LMA/NXE,
LA57 level consistency, PGE/PCIDE metadata consistency, and the current
PCID-0/no-flush/reserved-CR3-bit policy. It also re-reads FS/GS/KERNEL_GS bases
and verifies each nonzero base as an identity-mapped supervisor NX data anchor
in the candidate root.

The M148 descriptor audit composes M150 after the M147 live-range verifier.
These remain standalone software audits, not startup or READY-path calls.
They do not close every offset-based segment reference, nor do they provide
runtime proof across a CR3 transition.



## M150 CPU-mode and segment-base verifier

M150 adds `address_space_build_verify_cpu_state`. It compares the captured
CR0/CR3/CR4/EFER to the active `PAGING_INFO` after
`paging_space_validate_pair` revalidates the live CPU context, target/active
mode compatibility, PCID-0 metadata, and root ownership. It enforces PE/PG/WP,
PAE, LME/LMA/NXE, LA57 level consistency, PGE/PCIDE metadata consistency,
CR3 physical-width/root consistency, zero PCID, and no-flush/reserved-bit policy.

It re-reads IA32_FS_BASE, IA32_GS_BASE, and IA32_KERNEL_GS_BASE. Each nonzero
base must resolve in the candidate as a supervisor identity-mapped NX data
anchor, allowing 4-KiB, 2-MiB, or 1-GiB WB/PAT0 non-global leaves with the
correct leaf-specific PAT bit. The mapping may be writable or read-only. This
checks the base anchor, not every offset-based segment reference.

M148's descriptor auditor composes M150 after M147. Neither routine is called
by startup or the activation READY path. Neither performs a CR write, TLB
invalidation, MSR write, or address-space switch. This remains software
precondition checking; NMI/MCE behavior and a closed-world post-switch pointer
inventory remain outstanding gates.

## Explicit exclusions and unresolved dependencies

- **Inherited firmware page tables:** the candidate root is independent of the
  active UEFI root. After the switch, no code may depend on dereferencing the
  old root or its intermediate tables. The current resolver is read-only and
  uses inherited identity mappings during construction; that resolver is not a
  post-switch writable page-table backend.
- **APIC MMIO:** startup reads `IA32_APIC_BASE` with `RDMSR` and cross-checks
  ACPI MADT metadata. It does not map or dereference the Local APIC MMIO window.
  No APIC MMIO mapping is required by the currently executed BSP startup path.
- **PCIe ECAM:** MCFG windows are inventoried only. Authorization and mapping
  are not called from startup; no ECAM aperture is included in the boot map.
  Any future PCI configuration access must first establish resource ownership,
  UC policy, alias exclusion, and an explicit mapping lifetime.
- **AP trampoline and AP resources:** BootInfo publishes the reserved low-memory
  trampoline page, but the current BSP transition plan does not map that page,
  AP stacks, or AP-local descriptor state. APs remain offline. This is an
  explicit exclusion, not an implicit guarantee.
- **Future runtime resources:** scheduler stacks, per-CPU state, interrupt
  controllers/handlers, dynamically allocated mappings, and any future
  framebuffer/driver buffers are outside this startup snapshot. They require
  a runtime mapping/lifetime manager before they can be used after a switch.
- **External pointer closure:** kernel BSS/data contains many pointers into
  firmware and allocator-owned ranges. The source audit cannot prove every
  pointer that may be dereferenced after a future switch is within the planned
  ranges. A closed-world live-reference inventory is still required.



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
other processors. It is not invoked by startup or activation READY and does
not execute a CR3 switch. Cache/PAT/MTRR, CR, page-table, and TLB state remain
unchanged.

## Required gates before any CR3 write

1. Define a single assembly transition stub with a fixed ABI and a documented
   no-return/failure strategy. It must execute from a page mapped identically
   in both roots and switch to a stack mapped by the candidate before any
   candidate-only reference is used.
2. Before the switch, walk the actual current RIP, RSP, return address, GDT,
   IDT, TSS, all IST stacks, kernel image sections, BootInfo, raw UEFI map,
   ACPI ranges, framebuffer and transition stub in the candidate root. Verify
   physical identity, supervisor permissions, NX/W^X policy and cache type.
3. Prove that all descriptor bases, IDT gate targets, TSS RSP0/IST pointers,
   exception handlers and any fault-time memory are mapped in the candidate.
   Keep IF=0; define NMI and machine-check behavior separately because CLI does
   not mask them.
4. Ensure the active CR3 value and paging mode are compatible with the
   candidate. Preserve LA57, NXE, PCID and global-page semantics; use the
   required PCID-0 flushing CR3 load and never set the no-flush bit.
5. Prove all post-switch data references and indirect call targets have
   resident mappings. Do not rely on the old UEFI root, firmware-only aliases,
   unowned page-table write aliases, or an incomplete root inventory.
6. Add a QEMU/OVMF transition test that records a pre-switch checkpoint,
   switches once, validates post-switch RIP/RSP/descriptors and a fault-safe
   serial checkpoint, then exercises a controlled page fault. Physical hardware
   validation remains a separate gate.
7. Keep AP startup, ECAM, general device MMIO, scheduler execution and interrupt
   enablement disabled until their own resource and lifecycle audits pass.

## Activation boundary

M145 does not add an activation backend and does not change startup. The active
UEFI root remains in use. The existing READY report is only a software
precondition seal for an inactive root; it is not a certificate that the live
machine state and all future references are continuous across a CR3 change.


## M152 NMI/double-fault/machine-check fault-path audit

M152 adds `address_space_build_verify_fault_path`. It composes the M148
descriptor verifier, then explicitly checks candidate mappings for the common
exception entry, fatal dispatcher, bounded COM1 serial writer, fatal/CS
diagnostic messages, exception diagnostic storage, and UART-ready byte. Each range uses the same
IF-clear, live PAT/MTRR freshness and per-page effective-WB verifier added in
M151.

The linker and boot-map audit ties those dependencies to full kernel
protection-class extents: `.text` R/X, `.rdata` R/NX, and `.data` plus `.bss`
RW/NX. The boot-map seal re-walks all pages in those ranges. The fatal path
records the exception frame and CR2, optionally emits a bounded COM1 message
using port I/O, and halts. COM1 is not an MMIO mapping dependency.

This is a mapping/dependency proof, not a fault-injection test. IF=0 does not
mask NMI or machine check. The handler does not decode MCG_STATUS or machine-
check banks, implement nested-NMI/recoverable-MCE behavior, or set up AP-local
TSS/IST resources. The API is not invoked by startup or activation READY; no
CR3 switch or hardware fault injection was performed.


## M153 QEMU NMI delivery smoke test

M153 adds a vector-2-specific diagnostic message in the fatal dispatcher and
extends `address_space_build_verify_fault_path` to require that message as a
supervisor RO/NX candidate-root range. A separate `qemu-nmi-test` CI gate boots
the ordinary image to READY, uses a private QEMU HMP Unix monitor to issue the
`nmi` command, and requires the serial sequence READY → vector-2 NMI marker →
generic fatal halt marker. It also checks that the emulator remains alive in
the fatal HLT loop.

This is an emulated NMI-delivery test for the NMI IDT/IST2 path. It is not a
double-fault or machine-check injection test and is not physical-hardware
validation. The candidate-root fault-path verifier remains opt-in and is not
called during startup or by the normal QEMU NMI run; no CR3 transition occurs.


## M154 QEMU machine-check delivery smoke test

M154 adds a vector-18 fatal diagnostic and extends the candidate fault-path
range audit to include its supervisor RO/NX message. The qemu-mce-test
workflow stage starts a separate QEMU/OVMF boot, waits for all ordinary READY
milestones, injects a synthetic uncorrected machine check on CPU 0 through the
private HMP monitor, and requires READY → vector-18 marker → generic fatal
marker while QEMU remains active in the HLT loop.

This verifies QEMU-emulated delivery through the installed vector-18/IST3
path, not a physical hardware event. It does not decode machine-check banks or
recover. The test does not enable MCE or write CR4/MSRs during normal startup;
the emulator's supported CPU/firmware state must accept the injection.
Candidate-root verification remains opt-in and no CR3 switch occurs.


## M155 generation-sealed transition precondition snapshot

M155 integrates `address_space_build_verify_transition_preconditions` with the
M153/M154 fault-path verifier. It captures the build seal, paging-space and
mapping-ledger generations, allocator generation and inventory pointers/counts,
root-set generation/header/candidate descriptor, installer result identities,
paging-context callback pointers/cookies, and cache-policy record. Mutable
metadata is sampled while holding the shared page-table mutation lock. The
lock is then released for the composed descriptor and transition-range audit,
with live paging-pair and PAT/MTRR checks. The verifier reacquires the lock and
rechecks the snapshots before returning success; it also performs final live
paging-pair/cache checks after releasing the lock.

This closes the time-of-check/time-of-use gap between independent range proofs
and their shared software metadata. Errors fail closed for lock contention,
registry corruption, stale generations, and cache-state drift. M159 integrates
the routine into `address_space_build_prepare_activation`: it captures a fresh
BSP transition-state record and calls this verifier immediately before the
paging-space metadata seal. It remains opt-in because startup does not call the
activation-readiness API, and the QEMU NMI/MCE/double-fault smoke tests do not
call it. It does not change CR0/CR3/CR4, MSRs, paging structures, TLB state,
descriptor registers, or interrupt state; IF must already be clear. It does not
load CR3.


M155 integration validation passed in GitHub Actions run 401 (run ID
48887127067), including the generation-snapshot structural audit, native
assembly/link, normal QEMU/OVMF boot, and separate QEMU NMI/MCE delivery checks.
The exception-delivery harnesses accept either the completed identity-map plan
marker or the kernel's explicit identity-map-plan-unavailable marker, because
that inactive plan is not a prerequisite for exercising the installed exception
handlers after READY. The normal boot gate remains stricter and still requires
the completed identity-map plan marker.


## M156 vector-8 diagnostic continuity

M156 adds a double-fault-only serial marker to the fatal dispatcher and extends
`address_space_build_verify_fault_path` to require that message as a
supervisor RO/NX candidate-root mapping. Vector 8 continues to use the existing
IST1 gate and dedicated double-fault stack, both of which are checked by the
composed descriptor-state verifier.

The marker is intended to identify vector-8 delivery in a future isolated
QEMU test. M156 does not itself inject a double fault; normal startup and
activation remain unchanged. The verifier remains opt-in and no CR3 transition
occurs.



## M157 QEMU double-fault / IST1 delivery test

M157 adds a dedicated `double_fault_test_trigger` routine and includes its
supervisor RO/X extent in `address_space_build_verify_fault_path`. A separate
QEMU boot reaches READY, then the test harness attaches through a private QMP/GDB
Unix sockets, resolves the relocated trigger address from the paused guest RIP
and kernel.map, and arms a one-shot NMI return before redirecting RIP to the trigger (the
interrupted RSP remains valid). A QMP-injected NMI wakes the halted BSP; the
armed handler clears its flag and returns. The trigger then installs a
non-canonical RSP; its PUSH causes #SS, and failure to deliver #SS on that stack
causes a real #DF. Passing requires the vector-8 marker, common fatal marker,
and live QEMU HLT loop, thereby exercising the vector-8 gate and IST1 path.

This changes registers only in the isolated QEMU test VM. No startup fault
trigger, CR3 transition, or paging-structure mutation is added. The GDB socket
is private to the test run. Physical-hardware delivery and recovery remain
outside the scope.


## M159 activation-readiness integration

CI validation: run #510, attempt 2 (run ID 48894077805) passed all 18
workflow steps on branch-head commit 71b0032fec98e42c1a98722b29c618764165adc9.
Native NASM assembly/link and all source/ABI/host suites passed. Ordinary
OVMF/QEMU boot and separate NMI/MCE/#DF delivery tests also passed. The
activation-readiness function itself is not called by normal startup, so this
does not claim a live candidate-root invocation or CR3 transition.


The aggregate transition-precondition verifier is now called from
`address_space_build_prepare_activation` after the independent boot-mapping
rewalk and immediately before `paging_space_seal_for_activation`. The caller
captures the live BSP continuation, descriptor registers, control-register
state, and FS/GS base snapshot into an aligned 144-byte local buffer; the
aggregate verifier checks the candidate against that snapshot, rechecks root,
allocator, registry, installer, callback, and cache generations around its
unlocked range audit, and returns a precise fail-closed error to the activation
report.

This integration does not call the activation API from startup and does not
write CR3 or modify page tables/TLB/descriptor state. The QEMU exception-delivery
tests remain separate and do not activate the candidate root. A READY report
continues to mean that software preconditions passed and that PCID 0 requires a
future flushing CR3 load; it is not evidence of an executed address-space
transition.


## M160 fatal exception-path dependency composition

M160 makes the generation-sealed transition-precondition gate call
`address_space_build_verify_fault_path`. That routine itself composes the full
descriptor-state audit and validates candidate-root mappings of `isr_common`,
`kernel_exception_dispatch`, `arch_serial_write`, the fatal and saved-CS
diagnostic messages, the NMI, MCE and double-fault messages,
`fault_diagnostics_start/end`, and `serial_ready`. It
checks the required supervisor R/X, R/NX, and W/NX permissions through the
cache-aware transition-range verifier.

This makes the exception-delivery dependency chain part of activation READY,
rather than leaving M152 as an unrelated standalone audit. Errors fail closed
before `paging_space_seal_for_activation`; startup remains disconnected and
there is still no CR3 write, page-table mutation, or TLB operation.

M160 CI validation: run #539 (run ID 48895441477) passed all 18 workflow
steps, including native assembly/link, ordinary OVMF/QEMU boot, and separate
NMI/MCE/double-fault delivery tests. The new aggregate fault-path call is
assembled and source-contract tested. The activation-readiness API is not
invoked by startup, so no live candidate-root gate invocation or CR3 switch is
claimed.


## M176 startup activation-readiness integration

M176 connects the metadata-only readiness gate to the BSP startup path after
the M175 private-root build and build seal. The gate captures a fresh
continuation-state record and revalidates candidate RIP/RSP, GDT/GDTR,
IDT/IDTR, TR/TSS, RSP0/IST1/IST2/IST3 stacks, all IDT handler targets, the
fatal exception entry/dispatch/diagnostic path, active/candidate paging-mode
separation, allocator/installer/root-inventory identities, live PAT/MTRR
state, and generation stability. It then seals `PAGING_SPACE_INFO` and
publishes the activation-readiness report; startup independently validates
the report before printing the M176 success marker.

The M176 boot audit also resolved descriptor and permission details found by
the live verifier: FS/GS selectors inherited from UEFI are cleared after the
private GDT is loaded; code/data descriptor accessed bits are set in the GDT
images in advance; and the range walker reloads effective PTE flags after
leaf-size inspection before testing writable/NX properties.

GitHub Actions run #1096 (run ID `48997775468`) passed native assembly/link,
OVMF/QEMU readiness boot, NMI/vector-2, machine-check/vector-18,
double-fault/vector-8 through IST1, and final required-outcome enforcement.

The result is still only a software readiness proof. No candidate-root CR3
load, TLB invalidation, PCID transition, AP startup, SMP transition, or
physical-hardware activation is performed. PCID 0 and a flushing CR3 load are
required for a future activation; the actual transition trampoline and
post-switch recovery design remain separate work.


## M179–M181 BSP root handoff and post-switch checks

M179 adds a one-way BSP CR3 handoff at `kernel_idle`, after all firmware-backed
discovery and framebuffer work. The handoff reruns the M178 preflight, then
revalidates the root set, candidate lifecycle metadata, and BSP-only mutation
policy under the shared lock with IF=0. It loads the candidate root with PCID 0
and the no-flush bit clear. When PGE was initially enabled, a 1->0->1 toggle
flushes global translations; when PGE was clear, the CR3 reload already flushes
all entries and PGE is left untouched. Root descriptors and activation
generations are published only after CR3 readback succeeds, and the complete
root-set metadata is checked against live CR3 before unlocking.

M180 then walks the live kernel root using a resolver that returns allocator
table-page aliases through the verified high-half direct map. It checks code,
stack, and root-table self-mapping. M181 checks that the former firmware root
page's old identity address and VA 0 are absent. These are specific address
checks, not a proof that every former firmware table page is inaccessible via
all possible aliases.

The transition is BSP-only and is validated in OVMF/QEMU, including NMI,
machine-check, and double-fault delivery after handoff. AP startup, SMP TLB
shootdown, PCID>0, and physical-hardware qualification remain outstanding.
No alias-guard scan or page-table mutation is performed after handoff: the
retained root descriptors still need resolvers that can read all their table
pages through aliases available in the kernel root. Future root mutations must
not be enabled until that resolver migration is implemented and validated.
