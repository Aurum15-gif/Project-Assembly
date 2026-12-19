# SMP paging coordination and TLB shootdown contract

## Scope of this milestone

Milestone 73 adds the owner-aware global page-table mutation lock, a MADT-derived
CPU inventory, and a generation/acknowledgement-based TLB shootdown protocol.
Milestone 79 adds a read-only cross-CPU query so an AP can prove the BSP still
owns the mutation lock during its local resource/cache qualification.
It remains a coordination foundation, not complete SMP bring-up. Startup
publishes only the bootstrap processor (BSP) as ONLINE. Other MADT processors
are PRESENT but OFFLINE. M188 installs the fixed TLB-IPI transport and vector
0xF1, then proves delivery to the BSP itself. M189 sends a bounded INIT
assert/deassert sequence to the first enabled non-BSP MADT processor but does
not send SIPI or change the online inventory.

## Owner-aware global mutation lock

`paging_smp_current_apic_id` in Rust reads the executing CPU on each call.
It prefers EDX from a populated topology leaf (1Fh, then 0Bh), then EAX
from extended leaf 8000001Eh, then the legacy leaf-1 EBX high byte.

The shared aligned `paging_global_mutation_lock` qword is defined by
`kernel/rust/src/mm/alias_guard.rs`. The owner sidecar and the four lock
entry points are implemented in `kernel/rust/src/mm/paging_smp_lock.rs`.
The sidecar stores the full current APIC ID plus one; zero means no owner is
published.

- `paging_global_lock_try_acquire` requires IF=0, uses a non-blocking atomic
  compare/exchange, and returns success only after publishing the APIC owner.
  Contenders return BUSY rather than spinning with interrupts disabled.
- `paging_global_lock_is_owned` returns true only when IF=0, the lock word is
  held, and the current APIC ID matches the owner sidecar.
- `paging_global_lock_is_held_by` is a read-only cross-CPU query. Given an
  expected APIC ID, it requires IF=0 and verifies both the lock word and the
  APIC-ID+1 owner sidecar. It is intended for a BSP-held lock surrounding a
  remote AP's bounded read-only validation; it never transfers ownership.
- `paging_global_lock_release` clears the owner sidecar before publishing the
  unlocked word, and only the owning CPU can release it. Its small Rust-file
  assembly wrapper preserves RAX and the legacy caller-saved register contract.

Protected mapping, unmapping, root-inventory, MMIO-registry, and page-allocator
mutations use these helpers. A set lock word alone is not proof of ownership.
The allocator's claim/release operations also consult the SMP gate, so they
fail closed until the SMP coordinator is READY and while any shootdown is
pending or poisoned.

The lock is non-reentrant. The first AP is admitted only after the write-once
TLB-IPI sender is installed. The AP calls the online API itself with IF clear,
and enables interrupts only after its CPU record and active root are published
ONLINE. AP-local timer delivery on vector 33 supports preemptive dispatch
between AP-local threads without touching the BSP scheduler state. The BSP
opens the AP's CPU-local dispatch gate only after the remote GLOBAL TLB
acknowledgement and pending-barrier checks complete. Further MADT processors
beyond the current two-vCPU QEMU topology remain future work. Interrupt/NMI
reentrancy is not supported. All current protected callers must enter with
interrupts disabled and must not call back into a lock-taking path.

## CPU inventory and root membership

Rust module `mm::smp_lookup` checks the ready inventory and its bounded,
128-byte-aligned array before matching the full APIC ID. Lookup includes
offline processors and leaves admission checks to callers. The same module
checks shootdown addresses using the AP guard canonical-range predicate.

`paging_smp_init` consumes the already validated MADT processor inventory and
requires the executing APIC ID to appear exactly once. It rejects duplicate
APIC IDs, truncated or malformed processor records, capacity overflow, and
caller-storage overlap before publishing the SMP record. Initialization starts with only the BSP ONLINE and naming the active kernel
root. Other included MADT processors remain PRESENT/OFFLINE with zero active-
root and mailbox fields. Rust module `mm::smp_membership` admits the first SIPI-launched AP only after the
IPI callback is immutable and the AP proves its own current CR3/root generation
under the mutation lock.

The online API accepts only a registered `ACTIVE | FIRMWARE_COVERED` or
`ACTIVE | KERNEL_COVERED` root descriptor. Inactive address-space roots are
still registered and protected by the alias guard, but the kernel has no CR3
activation/context-switch path yet. `paging_smp_cpu_set_root` is a
serialized membership primitive for a future CR3-switch transaction; it does
not itself write CR3. The Rust offline transaction requires the caller to have stopped
scheduling work on the AP and requires that AP already to be running the
permanent firmware root.

Rust module `mm::smp_gate` checks the locked root inventory once and compares
each online CPU against the unique active physical root. It validates
CPU count/capacity bounds, array alignment and
non-wrapping extent, unique APIC IDs, exactly one online BSP, online-count
agreement, request/acknowledgement equality while idle, root membership, and
zeroed unused CPU slots. It also checks callback/flag consistency and refuses
all changes while a shootdown is pending or poisoned.

The Rust root-set validator retains the active record during validation.
`paging_smp_find_root_info_locked` returns it only after the full inventory,
current CR3, mutation-lock ownership, physical root and generation agree.

## BSP kernel-root metadata handoff

Kernel-root activation changes the active root-set descriptor from the
firmware-covered root to a kernel-covered root. The BSP CPU record is created
earlier by `paging_smp_init`, while the firmware root is still active, so its
`active_root_physical` field must be rebased after CR3 changes. Startup calls
`paging_smp_bsp_root_handoff` immediately after successful kernel-root
activation, under the owner-verified mutation lock with IF clear.

This narrow handoff requires exactly one online CPU (the BSP), no installed
IPI callback, an empty shootdown mailbox, a current CR3 matching the registered
active kernel-covered root, and a valid BSP CPU descriptor. It updates the
BSP's active-root physical address, root generation, paging mode, and virtual
address width. It intentionally does not call the general reclamation gate:
that gate correctly rejects the stale firmware-root record until this
one-time transition completes. The ordinary root-change API retains its
stronger post-handoff checks.

Before root finalization, Rust rejects a zero physical root, requires the
locked reclamation check to succeed and then checks every online CPU for
the target root. An offline CPU cannot hold the root in use.

## IPI transport callback

Rust entry point `paging_smp_set_ipi_sender` installs one write-once callback while exactly one
CPU is online, and verifies that the caller is that online BSP. The callback
ABI is documented in `include/paging_smp.inc`:

- RDI: destination APIC ID
- RSI: vector `PAGING_SMP_VECTOR_TLB` (`0xF1`)
- RDX: shootdown generation
- RCX: destination `PAGING_SMP_CPU` mailbox descriptor
- R8: caller cookie
- EAX: exactly `1` only when the IPI has been queued

The callback must not acquire the global mutation lock or change mailbox
contents. M188 installs `apic_send_tlb_ipi` after the kernel-root handoff and
only while the BSP owns the global mutation lock with IF clear. The callback
validates the destination CPU descriptor and exact request generation, then
uses a bounded xAPIC ICR or x2APIC ICR write. xAPIC delivery-status polling is
bounded; x2APIC preserves the full 32-bit destination ID. INIT/SIPI delivery
is not part of this fixed-vector transport.

## Shootdown protocol

The Rust TLB IPI handler checks the target CPU, pending generation and
root-set epoch without taking the sender's mutation lock. It publishes an
acknowledgement only after successful local invalidation.

Rust module `mm::smp_invalidate` executes the local flush after the handler
validates the request. Successful flushes finish with MFENCE before the
handler publishes its acknowledgement. Unsupported global flushes fail
without substituting a single-context reload.

The Rust shootdown initiator shares its target scan, IPI callback and
completion logic with the retry path. The caller holds the owner-verified
global lock with IF=0 and has already made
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
pending. Rust entry point `paging_smp_tlb_shootdown_poll` collects late
acknowledgements before retrying remote targets. Only matching request and
acknowledgement generations on valid, present, online CPUs count. A timeout
or failed resend retains the barrier and partial acknowledgement mask. A malformed mailbox, ownership/root mismatch, or invalidation
failure poisons the coordinator. Pending or poisoned state blocks further
mapping publication, root-inventory mutation, allocator claim, and page release.
There is deliberately no automatic timeout recovery that assumes a CPU has
stopped executing. The read-only APIC discovery routine added in Milestone 74
does not deliver an IPI or consume this transport contract.

## AP trampoline mapping validation

Milestones 77–79 add `ap_trampoline_validate_page`,
`ap_trampoline_validate_root`, and `ap_trampoline_validate_local_cache`. The
root validator checks the complete AP entry-code extent as supervisor
RO/executable/WB and requires `PAGE_OWNER_KERNEL` ownership for every physical
page. The complete page spans of the AP stack and CPU-local object must be
RW/NX/supervisor/WB, with dedicated `PAGE_OWNER_AP_STACK` or
`PAGE_OWNER_AP_CPU_LOCAL` ownership. The owner predicate checks full-page
coverage and excludes free-page overlap; allocator generations are rechecked.
The AP-local gate captures CPU features, active paging state, PAT, and MTRRs on
the executing AP, then reruns the resource proofs against that CPU's actual
cache state. The AP gate calls `paging_global_lock_is_held_by` before and after
the proof, requiring IF=0 and verifying that the lock word and owner sidecar
still name the BSP APIC ID. The BSP must retain that lock until the AP-side
proof completes. These are preparation/qualification APIs only: they do not
allocate resources, activate CR3, or send an IPI. Startup remains BSP-only. See
`docs/AP_TRAMPOLINE.md`.

## Current integration boundary

M188 installs the xAPIC/x2APIC fixed TLB-IPI sender, vector 0xF1 handler, and
write-once paging callback after the kernel-root handoff. A real BSP self-IPI
smoke proves the ICR path, vector dispatch, APIC-ID check, and EOI. M189 adds
bounded INIT assert/deassert transport; M190 adds bounded SIPI transport.
M191–M192 reserve, map, and initialize the first AP's stack and CPU-local
resources. M193 binds those resources to the real AP entry and publishes the
validated READY mailbox. M194 sends SIPI and verifies actual long-mode entry.
M195 installs the AP's private GDT/TSS/IST state and loads the shared immutable
IDT locally. M196 runs AP-local CPU, paging, PAT, and MTRR qualification before
the AP publishes ARRIVED. BSP retains the owner-verified global mutation lock
through the AP-side proof and releases it only after checking the cache-ready
state and matching APIC/launch/root tuple.

M197–M198 prepare and enter the AP-local idle thread while keeping the AP
OFFLINE. M199 installs the write-once TLB-IPI sender before the BSP requests
admission. The AP calls `paging_smp_cpu_online` itself with IF clear, a matching
APIC ID, its live CR3, and the startup root generation. The SMP layer verifies
the active root and empty shootdown mailbox under the owner-aware mutation
lock, publishes the CPU record ONLINE, and increments online_count. The AP
then enables interrupts and reports readiness; BSP requires online_count == 2.
M200 acquires the mutation lock and runs a bounded GLOBAL TLB invalidation
through the real 0xF1 IPI path. The AP validates the mailbox, performs local
invalidation (including global translations), publishes the matching
acknowledgement generation, and BSP verifies the AP's request/ack pair and
cleared pending barrier before scheduler startup. This proves remote delivery
and acknowledgement; the same protocol will be used after future PTE changes.
M201 enables AP-local timer delivery on vector 33. M202 adds AP-local
preemptive dispatch with two private thread frames and worker stacks; BSP
requires both AP threads to execute and the local switch count to advance.
The Stage 3 automated gate remains the authoritative check that all QEMU
vCPUs are online and running threads. See `docs/AP_TRAMPOLINE.md`.

Startup calls `paging_smp_init` only after the inherited page-table root has
passed the complete alias/ownership scan and before the empty MMIO registry is
initialized. If SMP initialization fails, MMIO registry initialization is
skipped and allocator claims/releases remain disabled by the SMP gate.

## Validation boundary

`tools/test_paging_smp.py`, `tools/test_apic_discovery.py`,
`tools/test_irq_dispatch.py`, and `tools/test_qemu_boot.py` cover the
reference model, sender/callback contracts, vector installation, EOI behavior,
the required self-IPI serial marker, and the M189 AP INIT target-ID marker. These
source/host tests do not execute the NASM routines or deliver a hardware IPI.
Native assembly/link and QEMU/OVMF validation remain required. M194–M199 now
execute the first AP through SIPI, install its per-CPU descriptors, qualify its
cache state, enter its idle thread, and admit it ONLINE with interrupts enabled.
M200 exercises a real remote GLOBAL TLB invalidation and verifies the AP's
acknowledgement before the BSP scheduler starts. M201 then starts a periodic
AP-local timer on vector 33 and requires a nonzero CPU-local tick before BSP
scheduler startup. M202 now exercises per-CPU preemptive dispatch on the first AP. PTE-mutation-
triggered reclamation and admission of processors beyond the two-vCPU QEMU
test remain future work.
CR3 activation for user address spaces, ECAM/device MMIO, USB writes, and
target-SSD writes remain disabled.


## Milestone 200 — remote global TLB invalidation

After M199 admits the AP with IF enabled, BSP acquires the owner-aware mutation lock and invokes `paging_smp_tlb_shootdown` with GLOBAL scope and the current root-set generation. This is an explicit global translation-cache synchronization barrier after AP startup; it clears non-global and global translations on every online CPU. The AP receives vector 0xF1 through its local APIC/IDT, validates the mailbox and root-set epoch, performs the local invalidation, and publishes the exact acknowledgement generation. BSP verifies the AP's request and acknowledgement generations match, its last_error is zero, and the global pending flag is clear before releasing the lock and starting the scheduler. A later mapping-change milestone will use the same path after PTE mutation and before page reclamation.
