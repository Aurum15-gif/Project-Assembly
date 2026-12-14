# Inactive-root 4-KiB page-table commit — Milestone 24

## Scope and intentionally narrow operation

Milestone 24 adds the first page-table write operation, but it is not a general
virtual-memory mapper. `paging_commit_map_4k` installs exactly one 4-KiB leaf
PTE into a **kernel-owned, inactive page-table tree** when the complete parent
hierarchy already exists and the selected PT slot is exactly zero. The guarded
entry `paging_commit_map_4k_guarded` accepts either that existing-parent plan
or a 4-KiB missing-path plan handled by the full allocator backend.

It rejects a target whose root physical page matches the current CR3 root,
even if the current CR3 uses another PCID. It rejects plans with a missing
intermediate table, huge-page demotion, a present or nonzero leaf slot, and an
already committed plan. It does not allocate intermediate tables, replace a
mapping, unmap a page, switch CR3, or invalidate the TLB.

Because the tree must be exclusive and not currently active, the store does not
change translations in the current address space. The owner/lifecycle callback
must also guarantee that this root has never been activated or that the next
activation flushes every associated PCID translation; inactivity by itself does
not prove that no stale tagged translations exist. Loading the new root is a
later operation and must use a deliberate CR3/PCID flush policy.

## Commit context and callbacks

`PAGING_COMMIT_CONTEXT` is now 104 bytes and provides:

- `edit_context`: the original `PAGING_EDIT_CONTEXT` used to regenerate the
  read-only plan.
- `active_paging_info`: a captured snapshot of the *currently active* paging
  context. The backend compares its raw CR3 to the live CR3 before and after
  callbacks and uses it to validate the writable alias.
- `table_owner_validator`: callback with `RDI=physical page`, `RSI=owner ID`,
  `RDX=cookie`; it must return exactly `EAX=1` only when the full page is
  `PAGE_OWNER_PAGE_TABLE`, eligible normal WB RAM, and exclusive to this
  inactive tree (not reachable as a page table from any active or other root).
  For the root it must also prove the address space has never been activated,
  or guarantee a complete PCID/TLB flush before its next activation; being
  inactive now does not rule out stale tagged translations.
- `writable_alias_resolver`: callback with `RDI=physical page`, `RSI=cookie`;
  it returns a stable, aligned alias in the currently active address space.
  Its contract must guarantee normal WB RAM and supervisor-writable access.
  The backend then walks that alias through `active_paging_info` and verifies
  exact physical translation, present, writable, and supervisor-only effective
  permissions.
- `serialization_lock`: must equal `&paging_global_mutation_lock`, the shared
  lock used by the alias guard, map commits, unmap, and MMIO registry mutation.
- `table_owner_id`: must equal `PAGE_OWNER_PAGE_TABLE`; flags and reserved
  fields must match their defined values.
- `mmio_registry`: required initialized registry header. Every map publication
  checks this ledger while the shared outer lock remains held.
- `mmio_handle`: zero for ordinary RAM mappings; for device MMIO it points to
  the exact live slot/generation/owner token authorizing the mapped interval.
- `cache_policy`: required `CACHE_POLICY_INFO` snapshot for every mapping. The
  publisher rechecks effective WB for ordinary leaves or effective UC for a
  claimed device leaf before storing any PTE.
- `reserved2`: must remain zero.

The writable-alias callback is trusted to enforce cache-type policy because
the current paging walker does not decode PAT/MTRR effective cache type. The
walker independently proves only the translated physical address and
architectural present/RW/US permissions. The callback must not treat a UEFI
WB descriptor capability as proof of current cache configuration.

## Transaction order and failure behavior

The caller must enter with local interrupts disabled. This prevents an
interrupt on the same CPU from re-entering and deadlocking on the lock. The
atomic lock serializes cooperating CPUs; every page-table writer for the
inactive tree must use the same lock, and callbacks must not re-enter this
backend.

Under the lock, the backend:

1. Verifies the captured active CR3 still matches hardware and differs from
the target root.
2. Reruns `paging_plan_map_4k` and compares all 112 bytes of the fresh plan to
the caller's snapshot.
3. Verifies ownership/exclusivity of the root and parent PT page.
4. Obtains a writable alias and walks it through the active root to prove that
   it maps the exact parent page with present, supervisor, effective RW
   permission.
5. Rechecks the active CR3 and requires the selected leaf qword to remain zero.
6. Performs one aligned 64-bit PTE store, fences it, and sets
   `PAGING_PLAN_FLAG_COMMITTED` in the plan.

All failure-capable checks precede the PTE store. Any failure releases the
lock and leaves the page table unchanged. The implementation has no rollback
path because it performs no allocation and has exactly one final store.

The backend requires IF=0 and the shared lock pointer. Ordinary calls acquire
and release the lock. The guarded wrapper first requires IF=0, current lock ownership, and an exact
`paging_alias_guard_held_for_range` proof for the planned physical page; it
cannot fall back to an ordinary lock acquisition when the proof is absent.
When the lock is already held, the single-page backend borrows it only if the
same exact 4-KiB physical leaf remains covered by the active BEGIN tuple. A
successful borrowed-lock commit deliberately retains the lock so the caller
can rebuild the page-access registry, refresh the all-root manifest, and
publish the lifecycle ledger before END. A failed borrowed-lock commit also
leaves the lock to the caller, which must close the exact guard.
The backend does not execute `CLI`, modify CR0/CR3/CR4/EFER, or execute
`INVLPG`.

## Milestone 68 — registry and cache-policy gate before publication

Both commit backends call `paging_mapping_policy_validate` while the global
mutation lock is held. The single-page backend invokes it immediately before
the one PTE store. The full backend invokes it after it has validated all
allocated table pages and zero target slots, but before publishing any parent
links or the leaf. The policy validates the full leaf's MAXPHYADDR bound and
registry overlap. A device mapping requires the exact live resource handle,
supervisor/NX/PAT[3] attributes, and a complete live UC proof. An ordinary
mapping requires PAT[0] and the captured MTRRs to prove effective WB for the
whole leaf; the PAT MSR is reread at commit time.

The only unclaimed UC mapping is the inherited GOP framebuffer, accepted only
for the exact boot-map validator/owner/cookie and WRITE|NX|PWT|PCD flags. This
preserves the existing boot-continuity path without opening a general
no-handle UC mapping path. Direct-map and boot-map installers must provide the
same cache-policy record in their commit context.

`docs/PAGING_MMIO_POLICY.md` describes lock ordering, the ABI extension, and
remaining runtime boundaries. Native assembly/link and VM boot are still
required before these source-level changes can be considered executable.

## Explicit limitations and next steps

The ordinary `paging_commit_map_4k` entry commits only into a preconstructed
tree with an existing empty PT entry. The guarded wrapper additionally delegates
a missing-path 4-KiB plan to `paging_commit_map_full`, which allocates missing
PDPT/PD/PT pages and rolls them back in LIFO order before publication failures.
Neither path unmaps, handles huge-page demotion, shares/clones kernel mappings,
or activates a new root. The exclusive-ownership callback is enforced by the
current address-space owner context and remains a trust boundary.

`tools/test_paging_commit.py` is a Python reference model. It covers active-root
rejection, interrupt and lock policy, stale-plan detection, root/parent
ownership, writable alias translation and permissions, existing leaf conflicts,
one-store success, and failure atomicity. These tests do not execute NASM.
NASM remains unavailable in the current workspace, so the module has not been
assembled or linked. QEMU/OVMF and physical-hardware testing have not been run.
The ordinary unguarded commit remains opt-in. Startup uses only the guarded
xAPIC mapping entry, with exact MMIO ownership and cache-policy checks.


## Root lifecycle requirement

An inactive root is not automatically free of cached translations. If an address
space has previously run with PCID enabled, its translations may remain tagged
after it stops being current. The `table_owner_validator` root check is therefore
a trust boundary: it must prove the root is newly constructed and has never been
activated, or record that the address-space activation path will perform the
required flush before reuse. The current bootstrap kernel retains a never-activated candidate root and an
explicit PCID-0 flush requirement. Startup does not activate the root; its only
commit use is the exact guarded xAPIC mapping described in
`docs/APIC_DISCOVERY.md`.
