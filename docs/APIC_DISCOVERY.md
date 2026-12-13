# BSP Local APIC discovery and AP-start planning (Milestone 74)

## Milestone 183 — timer-vector dispatch substrate

The private IDT reserves vector 32 for the BSP timer interrupt. A single
trusted kernel callback can be registered only while IF=0 and only before the
slot is occupied. The vector stub builds the same normalized register frame
used by the exception path, calls the registered callback with that frame,
and returns through `IRETQ`. An absent callback or unexpected vector is fatal.

The boot test invokes `INT 0x20` after the kernel-root CR3 handoff and requires
exactly one callback, valid vector and zero error-code fields, IF clear in the
saved RFLAGS, and rejection of duplicate callback registration before READY. The shared `include/irq_dispatch.inc` ABI
defines the normalized 160-byte frame (15 saved GPRs, vector, error code, RIP,
CS, and RFLAGS); callbacks receive its address in RDI and return normally.
Callbacks run with IF clear, obey the x86-64 callee-saved register convention,
and must not touch x87/MMX/SSE/AVX state until an interrupt FPU-state policy
exists. This validates the IDT gate, stub, dispatch, and return path without
enabling hardware interrupts. The callback owns any
future device-specific EOI operation. No PIC/PIT or Local APIC register is
programmed, no MMIO is dereferenced, and IF remains clear. The Local APIC page is now conditionally claimed and its future UC mapping
policy is authorized below; the remaining hardware step is an atomic PTE
installation under the sealed-root alias-manifest transaction.

The new `lapic_validate_resource_ownership` preflight runs after the BSP probe
and before MMIO registry initialization. It checks that the MADT's 4-KiB Local
APIC register page is contained in exactly one UC
`EFI_MEMORY_MAPPED_IO` descriptor in the complete UEFI memory inventory. It
rejects descriptor aliases, incomplete inventories, malformed reservation
ledgers, and any overlap with the five boot-owned reservations. It is metadata
validation only: it records a pass/fail status but does not itself create a
registry claim or install a mapping. After registry initialization, startup
conditionally claims the page as `MMIO_RESOURCE_KIND_LAPIC` inside an exact
alias-guard BEGIN/END transaction. A failed BEGIN or claim leaves the page
unmapped; a failed END halts with the global mutation lock retained. A
successful claim is retained in `lapic_mmio_handle`. While the same guard
transaction remains held, startup also pre-authorizes the exact future
supervisor RW/NX, PAT-index-3 mapping against that live handle and verifies
PAT[3]/MTRR UC policy with `cache_policy_range_is_uc`. This is mapping-policy
authorization only; the page remains unmapped and is not dereferenced.

PTE installation is deliberately deferred. The current full-commit backend
acquires the global mutation lock itself and accepts only inactive roots, so it
cannot be nested inside the alias-guard transaction protecting the resource
claim. The alias guard now exposes operation 5,
`paging_alias_guard_refresh_locked`: after a guarded inactive-root mutation,
it borrows the existing lock, revalidates the exact BEGIN tuple and root-set
snapshot, rescans every root, and rebuilds the sealed manifest without
releasing the transaction. A failed refresh invalidates the old manifest and
must be treated as fatal after any PTE publication. The full-commit backend now exposes
`paging_commit_map_4k_guarded`, restricted to a missing-path 4-KiB leaf. It
borrows the global lock only when the caller owns the exact range guard and
retains that lock after successful PTE publication. The verified address-space
ledger API can now also borrow the lock, but only when the exact requested
physical extent is covered by the active alias guard; it does not release the
caller's lock. This enables one transaction to publish the PTE, refresh the
active-root page-access registry for newly allocated table pages, rebuild and
validate the sealed all-root alias manifest, register the verified translation
in the candidate root's mapping ledger, and finally END the original guard.
Every post-publication step must succeed; otherwise startup must halt with the
lock retained. Allocator-generation detail: `page_access_register_verified` deliberately
invalidates all existing access rows when the page allocator generation
changes. Registering only the newly allocated table pages after the guarded
commit would therefore discard the prior root/table/data access inventory.
The refresh must rebuild the complete access registry from the candidate root,
the persistent table-allocation journal (including the newly appended pages),
and every retained data extent. The table journal's LIFO release contract must
remain intact; a transaction-local cookie containing only the new tables is
not a sufficient refresh source.

The remaining integration work is to construct the kernel-root edit plan and
allocator context, append new table allocations to the complete persistent
journal, rebuild and verify the complete page-access registry, and connect the
MMIO-specific owner validator and ledger request.
The no-active-root-mutation rule and UC proof for the exact leaf remain
mandatory. Startup still stops after claim and mapping-policy authorization.


Milestone 75 adds a separate, packaged AP trampoline image and a mailbox
preparation helper. See `docs/AP_TRAMPOLINE.md` for its image/ABI, transition,
and activation boundary. The BSP probe and INIT/SIPI command-template format
below remain read-only; the v75 helper only fills the SIPI vector after its
below-1-MiB page/root provenance callbacks succeed. No code sends the command.

## Scope

Milestone 74 adds a read-only BSP Local APIC preflight and a pure INIT/SIPI
command-template builder. It does not initialize or enable an APIC, map or read
Local APIC registers, configure the I/O APIC, install an APIC interrupt handler,
send an IPI, or start an application processor.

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
   check fails, startup continues without LAPIC mapping or register access.
   The guarded commit reuses the
   persistent table-allocation journal, rebuilds the complete active-root
   page-access registry, refreshes the all-root alias manifest, registers the
   exact LAPI mapping in the lifecycle ledger, and only then ends the guard.

An APIC probe failure is reported but does not attempt to repair or reconfigure
firmware APIC mode. The APs remain PRESENT/OFFLINE in the SMP inventory.

## Deliberate limits and next gates

This milestone does not provide:

- LAPIC register reads/writes, EOI, ICR writes, timer configuration, or
  hardware timer delivery. When all xAPIC preflights and guarded publication
  steps succeed, the register page is mapped supervisor RW/NX with effective
  UC policy in the inactive kernel root, but startup never dereferences it.
  If the mapping transaction cannot complete before PTE publication, it is
  skipped safely. In x2APIC mode no legacy MMIO page is claimed
  or mapped; future register access must use the x2APIC MSR interface;
- INIT/SIPI delivery or startup retry;
- an AP startup stack allocator and root-specific identity-map proof for the
  already-loaded low SIPI page. Milestone 76 loads the 4 KiB image into a
  reserved `EfiLoaderData` page and publishes it in BootInfo v2; it is not
  invoked by startup;
- Local APIC ICR writes or INIT/SIPI transport. The v75 helper prepares a
  single-flight mailbox and SIPI vector only;
- per-AP permanent GDT/TSS/IST/IDT setup or the TLB shootdown IPI vector handler;
- AP admission to the online CPU inventory, scheduler execution, or CR3 switching.

Those operations require root-specific mapping validation of the reserved AP
trampoline, an AP startup stack, use of the already-authorized xAPIC mapping (or
the x2APIC MSR interface), IDT/handler registration, INIT/SIPI transport with
bounded timeout and recovery behavior, and per-CPU initialization. See `docs/AP_TRAMPOLINE.md` for the
current trampoline-specific constraints, including its 32-bit CR3 bridge.
The current system remains BSP-only. The IPI sender is not installed and the
TLB shootdown handler is not connected. The LAPIC mapping is not evidence of
timer readiness or interrupt delivery.

## Validation boundary

`tools/test_apic_discovery.py` provides a Python reference model and source
contracts. `tools/test_kernel_startup.py` checks startup ordering and confirms
that APIC probing is nonfatal and no IPI/AP-start path is called. These tests
do not execute NASM or hardware registers. NASM assembly/link and QEMU/OVMF
boot remain required before this code can be trusted on hardware.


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

The composite address-space mapping-owner context includes the probed LAPIC physical base. Its dedicated `0x4C415049` owner case accepts only that exact nonzero page and the ledger permission subset `WRITE|NX` (supervisor because USER is absent). It does not replace the mapping-commit policy: `paging_mapping_policy_validate` must still validate the live MMIO registry handle and independently recheck the complete leaf's effective UC type before publishing a PTE. The new branch therefore permits a future verified LAPIC mapping to be represented in the lifecycle ledger without allowing arbitrary pages to claim the LAPIC owner tag. Startup has not yet invoked this path.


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

This does not enable xAPIC register access, timer delivery, EOI, IPI transport,
or AP startup. Native assembly/link and OVMF/QEMU execution are still required.
