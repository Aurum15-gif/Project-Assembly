# AP stack guard-page reservations

## Policy

Each AP stack reserves exactly one virtual 4-KiB page immediately below its
mapped stack extent. The guard is a virtual reservation; it is not a physical
allocator claim and has no PTE. The reservation is bound to the target root
physical address, guard and stack virtual bases, stack page count, launch
generation, APIC ID, owner tag, and canonical-address width.

A guard reservation is valid only for an inactive, unsealed, never-activated
address space with a valid mapping ledger. The caller has IF=0 and obtains the
shared page-table mutation lock through the registry API. A new reservation
requires the guard PTE and every stack destination PTE to be absent. An exact
re-registration for the same launch and stack extent is idempotent; it still
requires the guard PTE to be absent and is used when resuming mapping, ledger,
or rollback recovery. A different launch or extent cannot adopt the row.

Reservations are root-scoped. Different inactive roots may reserve the same
virtual addresses, but guard-plus-stack intervals for one root must be
pairwise disjoint. The bounded registry has 256 rows and a generation counter.
An invalid, busy, over-capacity, or inconsistent registry fails closed.

## Mapping enforcement

`paging_plan_map_4k` checks every requested 4-KiB or 2-MiB leaf interval against
the root-scoped guard registry. The full-commit backends rerun planning while
holding the same mutation lock used by reservation, so a reservation cannot
race a committed mapping. `paging_space_register_verified` independently
checks the entire 4-KiB ledger range. The latter is a second boundary for a
custom mapper that does not use the generic planner.

`paging_guard_check_range` returns a distinct guard-overlap error, a registry
corruption/busy error, or success. Registry corruption and in-progress
mutation are rejected rather than interpreted as an empty registry.

## AP transaction lifetime

`ap_trampoline_resources_map` reserves the guard after its root, ledger,
identity, and capacity preflight and before the first mapping callback. The
reservation remains live after the stack pages are mapped and ledgered, and
through mapping, ledger-only, and rollback recovery. Exact re-registration
lets a recovery call prove it is resuming the same guard/stack tuple.

Rollback removes CPU-local mappings and then stack mappings in reverse order.
Only after every stack PTE and ledger row is gone does it call
`paging_guard_release`. If guard release fails after all unmaps succeeded, the
transaction remains `ROLLBACK_REQUIRED` with a guard-specific recovery marker;
retry can release the guard without issuing spurious unmap operations. The
release API independently verifies the guard and every stack PTE are absent
before removing the row.

A root that is being permanently reclaimed drops its guard rows in
`paging_root_set_finalize_retired`, but only after the root is RETIRING, the
mapping ledger is empty, all root entries are zero, and the SMP quiescence
proof succeeds. The root is already non-mappable before these rows are
forgotten. The root-release callback runs afterward under the same global
mutation lock.

## ABI

`PAGING_GUARD_RESERVATION` is a fixed 56-byte request. The internal registry
row is 64 bytes. Existing AP resource, request, mapping journal, and paging
space ABIs are unchanged. Constants and field offsets are defined in
`kernel/rust/src/mm/guard_registry.rs`, which asserts both record sizes.

## Validation boundary

`tools/test_paging_guard.py` contains reference-policy and source-contract
tests for canonicality, overflow, root scoping, idempotent recovery, mapping
planner and ledger enforcement, registry corruption, safe release, rollback
retry, and root retirement. The canonical-range, lifecycle-ledger overlap, registry-integrity, and
guard-conflict predicates, together with the public validator,
root-retirement cleanup, and reserve/release transaction entry points, are
called through the native host harness. This exercises the same Rust ABI
functions and registry storage used by the kernel. The Python reference
policy and assembly wiring checks continue to cover AP rollback sequencing
and caller integration.
Native assembly/link, QEMU/OVMF boot, and hardware validation remain required.
The feature is not called by startup and does not activate an AP or a target
root.
