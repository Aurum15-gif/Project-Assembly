# BSP Local APIC discovery and AP-start planning (Milestone 74)

## Milestone 188 — bounded BSP TLB IPI transport

After the kernel-root handoff and successful BSP APIC/timer preflight, startup
installs the write-once `paging_smp_set_ipi_sender` callback under the
owner-aware global paging lock. The callback uses the already-probed APIC mode:
xAPIC writes the destination high dword and fixed-vector low dword through the
guarded UC LAPIC mapping; x2APIC writes the complete destination/vector value
to MSR `0x830`. Both modes poll ICR delivery status with a finite budget.
The sender accepts only vector `PAGING_SMP_VECTOR_TLB` (`0xF1`), verifies
the lock is owned with IF clear, and never emits INIT/SIPI commands.

IDT vector 0xF1 uses the normalized long-mode interrupt frame. The handler
checks the current APIC ID, resolves the corresponding published SMP CPU
descriptor, and calls `paging_smp_handle_tlb_ipi` for live mailbox requests.
It then sends the mode-specific EOI. A one-shot startup smoke arms a BSP-only
branch, sends a real fixed IPI to the BSP through the same ICR transport, and
requires the vector handler to validate the BSP ID, clear the arm, count the
delivery, and EOI before printing the serial marker. The QEMU boot gate requires
that marker before scheduler readiness. This proves local IPI delivery and
handler wiring, not remote AP startup or multi-CPU shootdown.

The callback is immutable after installation and is ready for future remote
shootdown requests. AP admission remains gated until AP startup has installed
per-CPU resources and descriptors and the target CPU has passed
`paging_smp_cpu_online`.

## Milestone 189 — bounded AP INIT delivery

After the PIT-referenced BSP timer gate, startup selects the first enabled
non-BSP processor from the validated MADT inventory and builds the existing
INIT/SIPI command template. Under the owner-verified mutation lock with IF
clear, `apic_send_init_sequence` sends only INIT assert and INIT deassert.
xAPIC uses the guarded UC ICR mapping; x2APIC writes the full destination ID
and command to the ICR MSR. Both modes poll ICR delivery with a finite budget.
PIT channel 2 supplies two bounded 10-ms INIT delays without assuming a TSC
frequency.

The QEMU boot gate requires the APIC ID of the target AP in a serial marker and
requires the SMP online count to remain exactly one. The AP is left in
wait-for-SIPI state. M189 does not send SIPI, execute the trampoline, allocate
per-AP execution resources, or admit an AP to the scheduler. The existing
fixed TLB IPI transport remains separate and is still exercised by the BSP
self-delivery smoke.

## Milestone 190 — bounded SIPI delivery for a prepared trampoline

`apic_send_startup_sequence` accepts only the same request and command
sequence that `ap_trampoline_prepare` has successfully published. It
rechecks the exact below-1-MiB image page, identity-mapped image alias, SIPI
vector, READY mailbox state, APIC destination/mode, CR3, stack, entry,
CPU-local pointer, and both generation tokens. It independently rebuilds the
INIT template from the validated MADT before allowing hardware delivery.

The sender requires IF clear, the owner-verified global paging lock, and an
online count of exactly one. Both xAPIC and x2APIC paths poll ICR delivery
status with finite budgets. It sends two SIPIs with a bounded 200-us PIT
channel-2 interval and restores the previous speaker/gate bits. It never
modifies the mailbox. This is a transport primitive only: BSP startup does
not yet prepare a mailbox or call the SIPI sender, so APs remain offline.
The QEMU boot gate still tests INIT delivery, not AP trampoline execution.

## Milestone 184 — bounded PIT reference polling

The one-second Stage 1 timer gate uses 100 PIT channel-2 intervals of 11,932
input-clock cycles. Each interval's OUT2 wait is bounded by a 0x01000000-
iteration counter. If OUT2 never asserts, startup disables maskable interrupts
and takes the existing fatal timer path instead of spinning forever. The
timeout counter uses R8D, which the normalized vector-32 stub saves and restores
around hardware timer deliveries. A successful PIT interval advances the
outer 100-interval count; only after all intervals complete does startup
publish the tick count. The periodic timer remains enabled as the Stage 2
scheduler clock.

## Milestone 183 — BSP timer-vector dispatch and one-second tick gate

The private IDT reserves vector 32 for the BSP local-APIC timer. A single
trusted kernel callback can be registered only while IF=0 and only before the
slot is occupied. The vector stub builds the normalized 176-byte long-mode
interrupt frame, dispatches the callback, and returns through `IRETQ`. An absent
callback or unexpected vector is fatal. Callbacks obey the x86-64 callee-saved
register convention and must not touch x87/MMX/SSE/AVX state until an interrupt
FPU-state policy exists.

After the kernel-root CR3 handoff, startup registers the callback, verifies
the software `INT 0x20` path with saved IF clear, and confirms duplicate
registration is rejected. It then configures the local APIC timer. xAPIC mode
uses the exact guarded UC identity mapping described below; x2APIC mode uses
MSRs and does not claim or map the legacy MMIO page. Both modes clear TPR,
enable the local APIC in SVR, select divide-by-16, and start periodic vector 32
with an initial count of 100,000. The legacy PIC master and slave masks are
set to `0xFF` before STI.

The callback distinguishes the software smoke (saved IF=0) from hardware
timer deliveries (saved IF=1). Hardware deliveries increment the BSP tick
counter and issue EOI through xAPIC MMIO or the x2APIC EOI MSR. Startup enables
interrupts for a one-second reference window: PIT channel 2 is reprogrammed
for 100 intervals of 11,932 input-clock cycles (approximately 10 ms each).
Each OUT2 poll has the finite retry budget described in Milestone 184. Startup
then executes CLI, requires a nonzero tick count, and prints the count on
serial. The periodic timer remains enabled as the Stage 2 scheduler clock.
After the IPI callback is installed, startup briefly re-enables interrupts to
receive the BSP self-IPI. The QEMU boot gate requires the serial marker `Project Assembly: APIC timer ticks counted on serial for
1 s:` followed by a nonzero 16-digit hexadecimal count before READY. The host
standard and exception-delivery boot gates parse that count rather than accepting the marker alone.

The timer test does not configure the I/O APIC, unmask legacy PIC interrupts,
or route external devices. M189 separately sends bounded INIT assert/deassert
commands to the first enabled AP, leaving it in wait-for-SIPI state. On a
single-processor topology with no AP candidate, this stage records a clean
skip and continues without failing boot. M188 sends
one fixed TLB-vector IPI to the BSP as a transport smoke. M194 sends SIPI to
the first enabled AP; M195 installs its private GDT/TSS/IST state and loads
the shared IDT; M196 requires AP-local PAT/MTRR and root/resource qualification
before ARRIVED; M198 enters the AP's initial idle thread. M199 installs the
write-once TLB-IPI sender, then has the AP call the guarded online-admission API
with IF clear and its active kernel root. The AP validates its local IA32_APIC_BASE and, when required by the BSP mode,
enables x2APIC after checking the AP's CPUID feature. It reads back TPR=0 and
SVR=0x1FF; it enables interrupts only after its CPU record is ONLINE. The BSP verifies online_count == 2. The AP still has
no local timer or preemptive scheduling, and remote TLB shootdown has not yet
been exercised.

Milestone 75 adds a separate, packaged AP trampoline image and a mailbox
preparation helper. See `docs/AP_TRAMPOLINE.md` for its image/ABI, transition,
and activation boundary. The BSP probe and INIT/SIPI command-template format
below remain read-only; the v75 helper only fills the SIPI vector after its
below-1-MiB page/root provenance callbacks succeed. M190 adds a bounded SIPI sender for a fully prepared mailbox. M191–M194 connect
resource allocation, mapping, READY publication, SIPI delivery, and actual AP
entry execution. M195 installs AP-local descriptors; M196 performs AP-local
cache/root qualification before ARRIVED. The AP remains outside the online
inventory and scheduler.

## Scope

Milestone 74 established a read-only BSP Local APIC preflight and a pure
INIT/SIPI command-template builder. Those discovery and planning routines
remain read-only. Stage 1's Milestone 183 timer path is a separate, explicit
post-handoff operation: it uses the already-probed APIC mode and, in xAPIC
mode, the guarded UC LAPIC mapping. It does not configure the I/O APIC or route external devices. M189 adds a separate post-handoff INIT transport; M190 adds bounded SIPI
delivery. M194–M196 execute the first AP through its entry and descriptor/cache
qualification, but do not admit it online. M188's fixed TLB IPI is a separate
post-handoff transport path.

The ACPI/MADT startup order was corrected in this milestone. The validated
usable-memory plan and direct-map cache-policy checks now complete before
`acpi_discover` and `madt_parse`; both run before `paging_smp_init`. This is
required because `paging_smp_init` consumes the MADT processor inventory. The
previous startup order called the SMP initializer while the BSS MADT record
was still empty. Startup now performs these operations exactly once and then
runs the BSP APIC preflight after the BSP-only SMP coordinator is ready.

## `APIC_INFO` ABI

`include/apic_info.inc` defines a 48-byte record:

| Offset | Size | Field |
|---:|---:|---|
| 0 | 4 | Valid/enabled/BSP/x2APIC/topology-complete flags |
| 4 | 4 | APIC mode (`XAPIC=1`, `X2APIC=2`) |
| 8 | 8 | IA32_APIC_BASE physical base, checked against MADT and MAXPHYADDR |
| 16 | 4 | BSP APIC ID |
| 20 | 4 | MADT processor-record count (recognized type 0 and type 9 records) |
| 24 | 4 | AP candidates (eligible processors other than the BSP) |
| 28 | 4 | Enabled or online-capable processor count |
| 32 | 8 | Pointer to the validated `MADT_INFO` snapshot |
| 40 | 8 | Reserved, must remain zero |

`apic_probe_bsp(RDI=CPU_INFO*, RSI=MADT_INFO*, RDX=APIC_INFO*)` validates
pointer alignment, non-wrapping/disjoint records, CPU APIC/MSR features,
physical-address width, MADT validity/truncation/capacity, MADT processor
record types and flags, and unique eligible APIC IDs. It reads
`IA32_APIC_BASE` (MSR `0x1B`) and verifies that the APIC global-enable and BSP
bits are already set. Its physical base must match the MADT Local APIC address
and fit `MAXPHYADDR`.

In xAPIC mode, the BSP ID is taken from CPUID leaf 1 and all eligible MADT IDs
must fit the 8-bit destination field. In x2APIC mode, CPUID x2APIC support is
required and the full BSP ID is read from `IA32_X2APIC_APICID` (MSR `0x802`).
The MADT must contain the BSP exactly once and mark it enabled. The result is
published only after all cross-checks pass.

The routine uses `RDMSR` only. It does not issue `WRMSR`, map or dereference
the APIC MMIO window, read APIC version/ID registers, write the ICR, or modify
CR0/CR3/CR4/EFER.

## `APIC_IPI_SEQUENCE` ABI

`apic_prepare_startup_sequence(RDI=APIC_INFO*, RSI=destination APIC ID,
RDX=APIC_IPI_SEQUENCE*)` independently revalidates the MADT pointer/range,
record count, reserved fields, processor record types/flags, eligible-ID
uniqueness, exactly one enabled BSP, target uniqueness, and candidate count.
It refuses to target the BSP, an unknown processor, or a processor marked
only online-capable but not currently enabled. Such online-capable-only entries
remain inventoried but require a separate ACPI processor-hotplug enable path
before AP startup. The helper enforces the 8-bit xAPIC destination limit and
preserves the complete 32-bit x2APIC destination.

The 24-byte output is a command template. In Milestone 75,
`ap_trampoline_prepare` consumes this validated sequence under the owner-held
global paging lock, revalidates the MADT target, and adds the vector of the
validated low-memory trampoline image to `startup_low_base`. This prepares the
command only; no ICR/MSR/MMIO write or INIT/SIPI delivery occurs.

The 24-byte output is:

| Field | Value | Meaning |
|---|---:|---|
| `init_assert_low` | `0x0000C500` | INIT, level-triggered assert |
| `init_deassert_low` | `0x00008500` | INIT, level-triggered deassert |
| `startup_low_base` | `0x00000600` | SIPI delivery-mode bits; vector remains zero |

For xAPIC, `destination_high` contains the destination ID in bits 31:24. For
x2APIC, it contains the complete destination ID. The SIPI vector remains zero after `apic_prepare_startup_sequence` returns.
It is populated only by the separate v75 trampoline preparer after the caller
proves the image occupies an exclusive page below 1 MiB and the target CR3 maps
the image, AP entry, stack, and CPU-local record. No code writes the prepared
template to an ICR register.

## Startup behavior

Startup now performs, in order:

1. UEFI memory inventory, usable-range planning, direct-map cache-policy proof.
2. ACPI root discovery and bounded MADT parsing.
3. Inherited page-table root initialization and full alias/ownership scan.
4. BSP-only `paging_smp_init` from the validated MADT.
5. Nonfatal `apic_probe_bsp` read-only validation.
6. Empty MMIO registry initialization, only if the earlier root/SMP gates pass.
7. Conditional LAPIC ownership claim under a page-table alias-guard transaction
   (xAPIC only; x2APIC does not use the legacy MMIO page).
8. Exact-handle RW/NX UC mapping-policy authorization and live PAT/MTRR proof.
9. After the inactive kernel root is built, conditionally install the xAPIC
   page through a second exact alias-guard transaction. If any pre-publication
   check fails, the page remains unmapped and the later Stage 1 timer gate
   halts rather than attempting register access. The guarded commit reuses the
   persistent table-allocation journal, rebuilds the complete active-root
   page-access registry, refreshes the all-root alias manifest, registers the
   exact LAPI mapping in the lifecycle ledger, and only then ends the guard.
10. After the kernel-root handoff, register vector 32, enable the local APIC
    timer in periodic mode (xAPIC MMIO or x2APIC MSRs), mask the legacy PICs,
    and send EOI from the timer callback. Use 100 PIT channel-2 intervals to
    measure one second, then require and print a nonzero tick count on serial.
11. Install the write-once TLB IPI callback under the global mutation lock,
    send one fixed vector 0xF1 IPI to the BSP, and require the installed IDT
    handler to validate, count, and EOI the actual hardware delivery.

An APIC probe failure is reported without attempting to repair or reconfigure
firmware APIC mode. The Stage 1 timer gate then fails closed rather than
claiming timer readiness. The APs remain PRESENT/OFFLINE in the SMP inventory.

## Deliberate limits and next gates

This milestone does not provide:

- I/O APIC configuration, external-device interrupt routing, or device-specific
  interrupt handlers. The BSP local timer and fixed TLB IPI are enabled only
  after the kernel-root handoff; xAPIC register access uses the verified UC
  mapping and x2APIC uses the architectural MSR interface. If the xAPIC mapping
  cannot be published, the Stage 1 timer gate halts instead of continuing
  without timer delivery;
- retry/recovery and safe mailbox reuse after an uncertain AP launch. M194
  treats a timeout or FAILED mailbox as fatal and retains all resources;
- AP-side online admission after descriptor and AP-local cache qualification;
- AP admission to the online CPU inventory, scheduler execution, remote TLB
  shootdown, or CR3 switching.

M191–M193 now allocate, map, initialize, and bind the first AP's stack,
CPU-local record, executable entry, and low trampoline image into the sealed
kernel root. M194 uses the validated xAPIC/x2APIC transport to send SIPI and
requires the AP's matching ARRIVED tuple. M195 completes per-CPU descriptor setup and M196 completes AP-local cache
qualification. Remaining work is scheduler initialization, online admission,
remote TLB shootdown, and recovery/reuse policy, which remains fail-closed.
See `docs/AP_TRAMPOLINE.md` for the current trampoline-specific constraints,
including its 32-bit CR3 bridge.
M194 sends the validated SIPI pair after READY publication. M195 installs the
AP's private descriptors; M196 captures and verifies the AP's own CPU, paging,
PAT, and MTRR state and revalidates the complete resource root while BSP retains
the mutation lock. BSP accepts ARRIVED only with CACHE_READY and the matching
APIC/launch/root tuple, then releases the lock. The AP parks with IF clear;
`PAGING_SMP_INFO.online_count` remains one. No remote AP is yet admitted to
receive TLB shootdowns or run scheduler threads.
Timer readiness is still reported only after the one-second QEMU gate observes
a nonzero BSP tick count on serial; the separate IPI marker is also required
before READY.

## Validation boundary

`tools/test_apic_discovery.py` provides a Python reference model and source
contracts for read-only discovery plus bounded fixed-IPI transport.
`tools/test_irq_dispatch.py` covers vector-32 and vector-0xF1 dispatch,
mode-specific EOI, and normalized frame behavior. `tools/test_kernel_startup.py`
covers the post-handoff timer path. `tools/qemu_boot_test.py` requires both
the nonzero serial tick-count marker and the BSP self-IPI delivery marker
before READY. These source tests do not execute NASM or hardware registers;
native assembly/link and OVMF/QEMU validation remain required.


### Allocator generation and final address-space seal

The boot-map install record is an installation baseline, not the final
allocator seal. A guarded mapping transaction may allocate additional
intermediate page-table pages after boot-map installation. The final
`address_space_build_seal` therefore captures the allocator's current
generation after those operations, and requires it to be at least the
boot-map install generation. Activation readiness and the aggregate transition
precondition audit require the current allocator generation to equal that
final seal, while requiring the boot-map generation only to be no newer than
the current allocator generation. This preserves detection of post-seal
mutation without rejecting legitimate, explicitly audited allocations made
before the seal.


### LAPIC lifecycle-ledger owner validation

The composite address-space mapping-owner context includes the probed LAPIC physical base. Its dedicated `0x4C415049` owner case accepts only that exact nonzero page and the ledger permission subset `WRITE|NX` (supervisor because USER is absent). It does not replace the mapping-commit policy: `paging_mapping_policy_validate` must still validate the live MMIO registry handle and independently recheck the complete leaf's effective UC type before publishing a PTE. The new branch therefore permits a future verified LAPIC mapping to be represented in the lifecycle ledger without allowing arbitrary pages to claim the LAPIC owner tag. Startup invokes this path exactly once, inside the second exact alias-guard
transaction, after PTE publication and manifest refresh preflights.


### Guarded xAPIC mapping integration

For xAPIC mode only, startup attempts to install the exact MADT/APIC-probed
4-KiB physical page at its identity virtual address in the inactive kernel root.
The attempt is conditional on successful ownership, registry, and cache-policy
preflights; a pre-publication failure leaves the page unmapped and does not
enable register access.
The planner callback accepts only owner `0x4C415049`, the exact bound physical
base, and supervisor `WRITE|NX|PWT|PCD` mapping flags. The commit context carries
the live MMIO registry handle and cache-policy snapshot, so the commit-policy
gate independently revalidates the registry claim and effective UC type.

The second alias-guard transaction spans the guarded commit, full page-access
registry reconstruction, operation-5 all-root manifest refresh, and verified
lifecycle-ledger registration. Before PTE publication, startup reserves room in
the lifecycle ledger, persistent table journal, and rebuilt page-access
registry, and rejects ledger-generation overflow. The existing-parent commit
path and missing-parent allocation path both borrow only the exact guard lock
and retain it until the caller completes all publication steps. Newly allocated
table pages remain in the persistent direct-map allocation journal; rollback
retains its LIFO release contract. Any post-publication refresh, ledger, or
guard-END failure halts rather than exposing an inconsistent inactive root.

After the kernel-root handoff, startup dereferences the xAPIC page only to
program the BSP timer and send EOI; x2APIC uses MSRs. This does not enable IPI
transport, I/O APIC routing, or AP startup. Native assembly/link and OVMF/QEMU
execution are still required.


## Milestone 194 — bounded SIPI launch and AP arrival

Startup calls `apic_send_startup_sequence` only after the trampoline preparer
has published READY and the BSP has reacquired the global mutation lock with IF
clear. The sender independently revalidates the exact APIC record, request,
command sequence, low SIPI page/vector, and mailbox tuple before sending the
bounded two-SIPI sequence. The BSP releases the lock and then waits with a
finite budget for the AP entry's CPU-local ARRIVED publication.

A launch is considered successful only when the CPU-local APIC ID, launch
generation, and root generation match the request, the trampoline mailbox is
LONG_MODE with no error, and the online CPU count remains exactly one. This
proves AP instruction execution but deliberately does not admit the AP. The
per-CPU descriptor/IST, local-cache qualification, scheduler, and remote TLB
shootdown paths remain separate future milestones.


## Milestones 195–196 — AP descriptors and local cache qualification

M195 installs the AP's private GDT/TSS/IST state and loads the shared immutable IDT locally. M196 synchronizes the BSP's validated PAT and fixed/variable MTRRs to the AP with caching disabled, enables normal caching, captures AP-local CPU/paging/PAT/MTRR state, and rechecks the complete resource root before ARRIVED. BSP retains the global mutation lock until it accepts the cache-qualified ARRIVED tuple. The AP remains offline and IF remains clear.


## Milestone 199 — AP online admission after TLB transport setup

The BSP first installs the write-once TLB-IPI sender and verifies real self-delivery. It then requests admission from the already-running AP idle thread. The AP performs `paging_smp_cpu_online` with IF clear and its current CR3/root generation; the routine validates the active root and publishes the AP's CPU record ONLINE under the global mutation lock. The AP enables interrupts only after the online publication, so a TLB IPI arriving in that short window remains pending until STI and is then serviced by the AP-local IDT. BSP waits for the explicit interrupt-ready flag and online_count == 2. M200 performs a real GLOBAL TLB invalidation through vector 0xF1 and requires the AP's matching acknowledgement generation before BSP scheduler startup. M201 programs a periodic AP-local timer on vector 33 and requires a nonzero tick from the same admitted AP before BSP scheduler startup. Vector 33 has a dedicated restore path that does not consume the BSP scheduler switch frame.

The Rust startup planner checks the complete half-open storage intervals of
the APIC summary, MADT inventory and 24-byte sequence before publishing any
command. A sequence that overlaps the MADT returns the state error and leaves
the output untouched. Adjacent records are permitted.
