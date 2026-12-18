# Sealed Page-Table Root Inventory

## Purpose and boundary

The root inventory is the closed-world list used by the page-table alias guard.
It tracks the currently active firmware-inherited CR3 root and every additional
inactive root admitted by a narrowly validated registration transaction. The
normal full-address-space path registers roots only after the address-space
build seal. Milestone 168 also registers one deliberately empty bootstrap root
after verifying its allocator ownership, active writable-WB identity alias,
and 512 zero root entries; that root is not build-sealed or activation-ready.
A root record contains its `PAGING_INFO`, page-table resolver and cookie,
table-owner validator and cookie, and lifecycle flags.

The inventory does not allocate page tables, publish mappings, or authorize
device access. `paging_root_set_init_active` records the inherited root only.
Startup then performs alias-guard operation 3, which walks every present
page-table structure before it changes the root-set flags from READY to
COMPLETE|SEALED. The empty MMIO registry is initialized only after that scan
succeeds. The separate activation APIs perform tightly constrained BSP root
switches; they do not turn the inventory into a general scheduler or process
activation framework.

## Initial firmware root

Initialization is one-shot and requires an initially zeroed root-set header
and descriptor array. It accepts only the audited UEFI identity resolver and
the matching page-table owner validator. A table page is accepted only when a
complete, non-truncated saved UEFI memory map identifies exactly one descriptor
that contains the whole 4-KiB page and that descriptor is `EFI_LOADER_DATA` or
`EFI_BOOT_SERVICES_DATA`, marked reserved, and reports WB without restrictive,
runtime, ISA, or hot-plug attributes. Conventional RAM, MMIO, ACPI, runtime,
ambiguous, split, or overlapping ownership is rejected.

The initial firmware root is pinned to descriptor slot zero; the validator rejects any attempt to move it. Every unused descriptor slot must remain entirely zero. The initial root descriptor is published as READY, not SEALED. The validate-
only alias-guard operation must scan the full tree (including ancestor-cycle,
resolver, ownership, page-size, MAXPHYADDR, and scan-budget checks) before the
root set becomes COMPLETE|SEALED. Startup initializes the empty MMIO registry
only after this operation succeeds. If any check fails, the root inventory and
MMIO registry remain unavailable; startup does not fall back to a weaker root
list.

## Inactive-root lifecycle

`address_space_build_seal` registers a fully built, verified inactive root
before setting its build record's SEALED bit. The root descriptor references
the same `PAGING_INFO`, resolver, and owner-validation context used during the
build. Those records and callbacks must remain resident, stable, and valid for
the full lifetime of the registered root.

Milestone 168 adds one deliberately narrower bootstrap exception: the BSP
claims a single page-table-owned page, verifies the active identity translation
and effective WB policy, zeroes that page only through a registered verified
alias, checks all 512 entries are zero, and then registers a synthetic
`PAGING_INFO` with the UEFI-provenance bit cleared and an allocator-backed
table-owner callback. The root is structurally empty and its address-space
mapping ledger is initialized, but it has no kernel/boot/direct mappings, no
full build seal, and no activation readiness. The smoke does not run the
full alias-guard scan a second time after this new descriptor is added. The
sealed inventory's insertion API validates descriptor/root metadata and
generation under the shared lock; subsequent full alias scans will include
the added root. This bootstrap root is not an AP execution root.

`paging_root_set_register_inactive` and
`paging_root_set_unregister_inactive` require interrupts disabled and serialize
with the shared `paging_global_mutation_lock`. Registration validates the
sealed inventory, architectural-mode consistency, MAXPHYADDR, CR3/root
agreement, duplicate roots and metadata records, and non-overlapping record
storage before appending a generation-tracked descriptor. Ordinary inactive,
non-retiring removal refuses the current CR3 root even if a descriptor is
corrupted, compacts the array, clears the vacated slot, and advances the
generation. The newer retirement operation is intentionally different: once a
root is marked RETIRING, `paging_root_set_unregister_inactive` refuses it. A separate `paging_root_set_finalize_retired` gate is now available after the
caller has drained all mappings and detached/released all intermediate tables.
It requires an empty root page, an empty verified ledger, and a zero detached-
table release-failure counter. It releases the root page while the retiring
descriptor is still registered under the global mutation lock, then removes
the descriptor and marks the space metadata DESTROYED. Caller-owned metadata
must be released only after this call returns success. This is a finalization
gate, not an automatic recursive tree destroyer; see
`docs/PAGING_ROOT_DESTROY.md`.

### Inactive-root retirement and quarantine

`paging_root_set_retire_inactive` provides a one-way retirement transition for
an inactive, never-activated PCID-0 root. It requires IF=0, acquires the shared
`paging_global_mutation_lock`, validates the sealed inventory and full mapping
ledger, confirms the requested root matches the address-space records, checks
that the root is not the live CR3 root, and refuses generation exhaustion.
`PAGING_SPACE_INFO`, `PAGING_SPACE_CONTEXT`, and the target/active
`PAGING_INFO` records must be pairwise disjoint before any state is changed.
The context serialization-lock pointer must be exactly the shared global lock;
a private lock is not accepted.

On success, both the root descriptor and address-space record receive their
RETIRING bit and both generations advance while serialized. The descriptor
remains in the root inventory, so the alias guard continues scanning it. The
mapping policy refuses new PTE publication into that root, mapping-ledger
registration is refused, and activation sealing is refused. Existing mappings
may still be unmapped and their verified ledger rows removed. Retirement does
not itself clear mappings, unregister the root, reclaim table pages, release
owners, or free metadata.

A retiring descriptor cannot be removed by
`paging_root_set_unregister_inactive`. This intentional quarantine prevents a
root from disappearing from alias protection while its mappings or table
pages may still exist. The finalization API is stricter than ordinary
unregister: it requires an empty root, empty mapping ledger, no known table
release failures, and successful root-owner release while the descriptor is
still protected by the global lock. It does not drain mappings automatically.

Retirement is irreversible. Finalization is possible only after the entire
root has been emptied through independently verified unmap/teardown operations.
The finalization callback runs under the shared lock and is BSP-only; this does
not solve AP/SMP synchronization, interrupt reentrancy, or stuck-lock recovery.
The root-set requires exactly one active descriptor. Initially that is the
firmware-inherited root in slot zero. M178 adds a kernel-covered active-root
state that may occupy any registered slot and validates it against live CR3;
the firmware root then remains registered as inactive. The metadata-only
handoff preflight is not a CR3 transition. AP/SMP lifecycle synchronization
and recovery from a stuck global lock remain unsupported. The lock and callbacks are BSP-only, non-reentrant, bounded operations;
they are not approved for interrupt-handler use.

## BSP-only root activation

`paging_root_set_activate_kernel_root` performs the initial firmware-to-kernel
handoff. M211 adds `paging_root_set_switch_active_root` for a later, restricted
switch between two registered kernel-covered roots. It requires IF clear,
exactly one online BSP, no installed TLB-IPI sender, the live CR3 to match the
current registered root, and both source and target `PAGING_SPACE_INFO`
records to match their sealed PCID-0 lifecycle states. The target descriptor
must be registered inactive and must not carry UEFI firmware-root provenance.

The switch reloads CR3 with PCID 0 and bit 63 clear. When CR4.PGE is enabled it
toggles PGE off and back on to invalidate global translations as well. Under
the shared mutation lock it changes the active/inactive root flags, moves the
source space to TLB-flush-required, marks the target space ever-activated,
increments the target activation generation and root-set generation, and
rebases the sole BSP's `PAGING_SMP_CPU.active_root_physical` record through
`paging_smp_bsp_root_handoff`. A failed post-CR3 validation is fatal to the
caller because hardware and metadata may already have crossed the point of no
return.

The M211 user-exit handler only validates the vector-0x80 frame and rewrites
IRETQ to a CPL0 continuation. That continuation performs the root-set switch
after interrupt context has ended; the shared mutation lock is not acquired
from the interrupt handler. The process-root round trip is intentionally
single-BSP and occurs before AP admission. It does not provide an SMP
context-switch protocol, a general syscall ABI, or a scheduler-facing process
activation API.

## Alias scanning and MMIO

The full alias guard re-walks all registered roots during an ECAM authorization
transaction. The inventory generation, root array, count, capacity, descriptor
contents, and live CR3 identity are checked while the shared mutation lock is
held. Page-table writers and registry claim/release paths use that same lock so
a root cannot be added, removed, or mutated concurrently with the scan.

Root inventory initialization does not make an ECAM resource claim. The MMIO
registry starts empty, startup does not invoke `pcie_ecam_authorize_resource`,
and no ECAM/device mapping or PCI configuration access is enabled. A future
activation backend must update the active-root lifecycle in a separately
validated transaction before changing CR3.

## Runtime empty-root registration — Milestone 168

The BSP QEMU smoke invokes `page_allocator_inactive_root_smoke` after the
initial inherited-root inventory is sealed and the allocator/page-access
registry are ready. It allocates one page as `PAGE_OWNER_PAGE_TABLE`, walks
the active identity alias, requires exact translation, effective RW supervisor
permissions, PAT selector zero, and WB cache policy, then initializes the page
through `page_access_register_verified` and `page_access_zero_owned`. The
routine verifies every qword in the root page is zero before publishing it.

It then copies the active paging-mode snapshot to a distinct target
`PAGING_INFO`, substitutes the newly allocated root physical/CR3 base, clears
`PAGING_FLAG_UEFI_IDENTITY_VALIDATED`, builds an inactive descriptor with the
allocator-backed table-owner callback, and calls
`paging_root_set_register_inactive`. It verifies the sealed root inventory's
count/generation increment and the new descriptor row. Finally it initializes
an empty `PAGING_SPACE_INFO` ledger for the same root and verifies generation
1 and mapping count zero. The registered root page remains allocated and its
verified active identity alias remains the sole page-access row created by
this smoke.

GitHub Actions run #645 (run ID 48906668501) passed on commit
`aa97e6fcd127e1220229fbd1dd274abc96497b0d`. The ordered QEMU serial log
contains the inactive-root registration success marker before the kernel
idle-loop marker. Source/ABI audits, all host-validation groups, native
NASM assembly/link, normal OVMF/QEMU boot, NMI/vector-2,
machine-check/vector-18, and double-fault/vector-8 via IST1 passed; final CI
outcome enforcement passed.

This smoke proves only construction and metadata registration of an empty
inactive root. The newly added root has not yet undergone a second independent
full-tree alias scan, has no kernel/boot/direct-map leaves, and is not
build-sealed or activation-ready. It is not used for AP resources, and no CR3
or TLB state changes. AP startup and physical-hardware validation remain
outstanding.

## Validation

`tools/test_paging_root_set.py` provides reference-model and source-contract
coverage for strict UEFI table-page ownership, root registration/removal and
retirement, MAXPHYADDR and CR3 checks, architectural-mode consistency, caller
storage non-aliasing, generation/capacity exhaustion, startup ordering,
alias-guard sealing, and the retirement/map/unmap boundary. These tests do not execute NASM machine code.
Native assembly/link and QEMU/OVMF boot remain required before relying on this
code on real hardware.

Retired-root finalization is separately covered by
`tools/test_paging_root_destroy.py`, including the empty-root, release-failure,
metadata terminal-state, and callback ordering requirements. The test suite
still does not execute NASM machine code.


## Kernel-root inventory handoff preflight — Milestone 178

M178 extends the sealed root inventory so it can describe either the initial
firmware-covered active root or a future kernel-covered active root. Exactly
one active descriptor is permitted. The firmware root remains pinned to slot
zero while it is active; after a future handoff it may remain registered as an
inactive root, while the kernel-covered descriptor may be active at its
registered slot. The alias guard accepts and scans either active-root kind and
still verifies that the active descriptor matches live CR3.

Startup calls `paging_root_set_prepare_kernel_activation` after M176's
activation-readiness report has been independently checked. The preflight
requires the sealed root set and expected generation, a single firmware-active
root, and exactly one registered inactive candidate whose root physical and
CR3 snapshot agree. The candidate must use allocator-backed ownership metadata
rather than the UEFI identity-provenance flag. The operation is serialized
under the shared lock, requires the BSP mutation policy, and changes no root
flags, CR3, or TLB state. Startup emits an explicit marker that the firmware
root remains active.

M178 provides the inventory state needed by a later activation transaction; it
does not perform that transaction. No CR3 load, PGE toggle, TLB invalidation,
AP launch, or physical-hardware activation is claimed.


## BSP kernel-root activation — Milestones 179–181

M179 adds `paging_root_set_activate_kernel_root`, which reruns the M178
preflight, revalidates the root set and sealed candidate under the shared lock
with IF=0, loads the candidate CR3 with PCID 0/no-flush clear, and publishes
the firmware root as inactive and the kernel root as active/kernel-covered.
When PGE was initially enabled, the routine toggles it 1->0->1 to flush global
translations; when PGE was clear, the CR3 reload is sufficient and PGE remains
untouched. It validates the new active descriptor against live CR3 before
releasing the lock.

M180 adds a read-only direct-map table resolver and self-walks the kernel code,
live stack, and root-table direct-map alias after activation. M181 verifies that
the former firmware root page's identity address and VA 0 are not present.

Post-handoff root mutation remains disabled. The root descriptors still need
resolvers that can read every retained root's table pages from the kernel root
before a later alias-guard scan or mapping transaction can be safely enabled.
The generic lifecycle unmap path remains 4-KiB-only; AP/SMP and physical
hardware validation remain outstanding.
