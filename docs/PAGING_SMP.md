# SMP paging coordination and TLB shootdown contract

## Scope of this milestone

Milestone 73 adds the owner-aware global page-table mutation lock, a MADT-derived
CPU inventory, and a generation/acknowledgement-based TLB shootdown protocol.
It is a coordination foundation, not complete SMP bring-up. Startup publishes
only the bootstrap processor (BSP) as ONLINE. Other MADT processors are
recorded as PRESENT but OFFLINE. No AP is started, no local-APIC/x2APIC IPI
transport is installed, no IDT vector is registered, and no CR3 switch is
performed by this milestone.

The IPI vector value `0xF1` is part of the callback contract only. It is not
installed in the current IDT, and no hardware IPI is sent by startup.

## Owner-aware global mutation lock

The existing `paging_global_mutation_lock` remains the shared aligned qword
lock word. Milestone 73 adds a sidecar owner record containing the current
full APIC ID plus one; zero means no owner is published.

- `paging_global_lock_try_acquire` requires IF=0, uses a non-blocking atomic
  compare/exchange, and returns success only after publishing the APIC owner.
  Contenders return BUSY rather than spinning with interrupts disabled.
- `paging_global_lock_is_owned` returns true only when IF=0, the lock word is
  held, and the current APIC ID matches the owner sidecar.
- `paging_global_lock_release` clears the owner sidecar before publishing the
  unlocked word, and only the owning CPU can release it.

Protected mapping, unmapping, root-inventory, MMIO-registry, and page-allocator
mutations use these helpers. A set lock word alone is not proof of ownership.
The allocator's claim/release operations also consult the SMP gate, so they
fail closed until the SMP coordinator is READY and while any shootdown is
pending or poisoned.

The lock is non-reentrant, BSP/AP scheduler integration is not present, and
interrupt/NMI reentrancy is not supported. All current protected callers must
enter with interrupts disabled and must not call back into a lock-taking path.

## CPU inventory and root membership

`paging_smp_init` consumes the already validated MADT processor inventory and
requires the executing APIC ID to appear exactly once. It rejects duplicate
APIC IDs, truncated or malformed processor records, capacity overflow, and
caller-storage overlap before publishing the SMP record. Only the BSP starts
ONLINE and names the inherited firmware root. Other included MADT processors
remain PRESENT/OFFLINE with zero active-root and mailbox fields.

The coordinator currently permits online membership only for the validated
`ACTIVE | FIRMWARE_COVERED` firmware-root descriptor. Inactive address-space
roots are still registered and protected by the alias guard, but the kernel
has no CR3 activation/context-switch path yet. `paging_smp_cpu_set_root` is a
serialized membership primitive for a future CR3-switch transaction; it does
not itself write CR3. CPU-offline requires the caller to have stopped
scheduling work on the AP and requires that AP already to be running the
permanent firmware root.

The inventory validator checks CPU count/capacity bounds, array alignment and
non-wrapping extent, unique APIC IDs, exactly one online BSP, online-count
agreement, request/acknowledgement equality while idle, root membership, and
zeroed unused CPU slots. It also checks callback/flag consistency and refuses
all changes while a shootdown is pending or poisoned.

## IPI transport callback

`paging_smp_set_ipi_sender` installs one write-once callback while exactly one
CPU is online, and verifies that the caller is that online BSP. The callback
ABI is documented in `include/paging_smp.inc`:

- RDI: destination APIC ID
- RSI: vector `PAGING_SMP_VECTOR_TLB` (`0xF1`)
- RDX: shootdown generation
- RCX: destination `PAGING_SMP_CPU` mailbox descriptor
- R8: caller cookie
- EAX: exactly `1` only when the IPI has been queued

The callback must not acquire the global mutation lock or change mailbox
contents. It is not installed by current startup because local APIC/x2APIC
initialization, an IDT entry/interrupt stub, and AP startup are not yet
implemented.

## Shootdown protocol

The caller holds the owner-verified global lock with IF=0 and has already made
the PTE changes under that same lock. A monotonic 64-bit generation is written
to the shared request record and to every target CPU mailbox before dispatch.
The target set is derived from the online CPU inventory:

- PAGE: online CPUs currently running the exact root/generation receive
  `INVLPG` for one canonical virtual address.
- ROOT: online CPUs running that root reload CR3 with bit 63 cleared so a
  NOFLUSH request cannot suppress the flush.
- GLOBAL: all online CPUs are targeted. With PCIDE disabled, the handler
  toggles PGE when necessary and reloads CR3. With PCIDE enabled, it requires
  CPUID leaf 7 INVPCID support and uses INVPCID type 2; otherwise it reports
  UNSUPPORTED rather than claiming a partial global flush.

PAGE and ROOT scopes are refused for roots whose paging metadata says global
pages may be present. Global scope is the only supported path for a full global
translation invalidation.

The initiating CPU services its own mailbox synchronously. The IPI-side
handler checks the APIC ID, exact mailbox descriptor, request generation,
root physical address, root-set generation, target bit, and current CR3 for
non-global scopes. It performs the local invalidation and only then publishes
the acknowledgement generation. The handler does not acquire the global lock;
the initiating CPU retains that lock while collecting acknowledgements.

Completion requires every target generation to match its acknowledgement.
A transport failure or timeout leaves the exact generation and target mask
pending. `paging_smp_tlb_shootdown_poll` can retry delivery and collect late
acknowledgements. A malformed mailbox, ownership/root mismatch, or invalidation
failure poisons the coordinator. Pending or poisoned state blocks further
mapping publication, root-inventory mutation, allocator claim, and page release.
There is deliberately no automatic timeout recovery that assumes a CPU has
stopped executing. The read-only APIC discovery routine added in Milestone 74
does not deliver an IPI or consume this transport contract.

## AP trampoline mapping validation

Milestones 77–78 add concrete `ap_trampoline_validate_page` and
`ap_trampoline_validate_root` callbacks. They validate the BootInfo low-page
reservation and walk the exact target root through its trusted page-table
resolver. The low SIPI page requires an exact 4-KiB RW/executable supervisor WB
identity mapping; the AP entry must be executable. The complete page spans of
the AP stack and CPU-local object must be RW/NX/supervisor/WB, and every backing
page must carry the dedicated `PAGE_OWNER_AP_STACK` or
`PAGE_OWNER_AP_CPU_LOCAL` allocator ownership tag. The validator uses the
allocator's read-only owner predicate and rechecks its generation before
returning. PAT leaf encodings are page-size aware, and effective WB is checked
against the captured MTRR snapshot and current BSP PAT/CR0 state. This is
preparation-only validation: it does not allocate the objects, establish that
a future AP has identical cache state, activate CR3, or send an IPI. Startup
remains BSP-only. See `docs/AP_TRAMPOLINE.md`.

## Current integration boundary

The APIs and invariants are implemented and linked into both kernel outputs,
but current mapping/unmapping operations still target inactive roots and do
not call `paging_smp_tlb_shootdown`. There is no CR3 activation path and only
the BSP is online, so no live multi-CPU shootdown can occur in this build.
Milestone 74 validates the currently enabled BSP APIC mode read-only and
prepares INIT/SIPI command fields, but there is still no APIC MMIO mapping,
ICR/MSR write, AP trampoline, AP-start delivery, IDT vector handler, or
installed sender callback. The BSP-only initialization state must not be
mistaken for AP startup or validated SMP execution. See `docs/APIC_DISCOVERY.md`.

Startup calls `paging_smp_init` only after the inherited page-table root has
passed the complete alias/ownership scan and before the empty MMIO registry is
initialized. If SMP initialization fails, MMIO registry initialization is
skipped and allocator claims/releases remain disabled by the SMP gate.

## Validation boundary

`tools/test_paging_smp.py` exercises a Python reference model and source
contracts for owner checks, CPU inventory, shootdown generations, timeout and
late acknowledgements, poison handling, invalidation selection, and startup
wiring. It does not execute the NASM routines or deliver a hardware IPI.
NASM is unavailable in the current build environment, so no native assembly
or link is claimed. QEMU and OVMF are also unavailable, so no virtual firmware
boot, AP startup, SMP execution, TLB shootdown, or physical-hardware validation
is claimed. CR3 activation, ECAM/device MMIO, USB writes, and target-SSD writes
remain disabled.
