# M182 — post-handoff root-table resolver design

## Status

Source implementation now includes the bound-aperture activation gate and
post-handoff resolver checks described below. This remains source-level work:
Issue #41 stays open, and host tests, native assembly/link, and OVMF/QEMU
validation must pass before post-handoff mutation is enabled.

## Confirmed blocker

The current `direct_map_plan_build` consumes `MEMORY_USABLE_INFO`. The usable
memory planner admits only eligible `EfiConventionalMemory` ranges and
subtracts all non-conventional UEFI descriptors as reserved. In contrast,
`paging_validate_uefi_table_owner` accepts inherited page-table pages only
when each complete 4-KiB page is contained in exactly one reserved
`EfiLoaderData` or `EfiBootServicesData` descriptor with WB and safe
attributes.

Consequently, the allocator-RAM direct map is not evidence that inherited
firmware page-table pages are covered. The existing `direct_map_resolve_table`
correctly fails closed for any table page outside its planned ranges. It must
not be weakened to return an identity pointer or to accept a partially covered
page. Rebinding the retained firmware-root descriptor to that resolver without
first proving full-tree coverage would make the resolver contract false.

## Required architecture

### 1. Enumerate the complete inherited tree before CR3 handoff

While the firmware root is still active and the UEFI identity resolver is
valid, perform a bounded, read-only traversal of every present branch in the
retained firmware root. Reuse the alias guard's architectural checks:
canonical paging mode, MAXPHYADDR, NXE/LA57 consistency, reserved bits,
large-page alignment, owner validation, cycle detection, and visit budget.

Build a deduplicated manifest containing every table-page physical address,
including the root page. Each entry must retain its full 4-KiB extent. The
manifest must be complete before any alias mapping is published. Reject
overflow, duplicate ambiguity, budget exhaustion, owner mismatch, and
truncation.

The firmware root's current resolver must remain in place throughout this
phase. A root-page-only probe is insufficient: every child table page reached
by every present branch must be included.

### 2. Give reserved firmware table pages explicit kernel-root aliases

Do not add these pages to the general allocator or misclassify their UEFI
ownership. Instead, reserve a dedicated canonical kernel virtual aperture for
table-page inspection. Map exactly the manifest's pages into that aperture
using supervisor, read-only, NX, WB 4-KiB leaves.

The page-table pages used to construct this aperture must themselves be
allocator-owned and reachable through the already verified allocator direct
map. The mapping backend must use the shared mutation lock, the existing
UEFI table-page owner validator for each target page, and the established
MMIO/cache-policy checks. It must not claim, zero, free, or otherwise transfer
ownership of firmware table pages.

#### Sparse aperture layout derived from the existing manifest hash

The manifest implementation already maintains a 65,536-slot open-addressed
hash table, with PA+1 as the occupied-slot value and zero as the empty sentinel.
Its initial slot is:

```text
slot = ((physical_page >> 12) * 0x7F4A7C15) & 0xFFFF
```

Collisions advance by one slot with wraparound. The aperture can reuse that
exact slot as its virtual-page index:

```text
VA = aperture_base + slot * 4096
```

Only occupied hash slots receive PTEs. Empty slots remain unmapped. At the
current 32,768-page manifest limit this is a sparse 65,536-slot (256 MiB)
virtual interval with at most 32,768 4-KiB leaves. This avoids a second
per-page PA-to-VA index and makes lookup use the same probe sequence as
manifest insertion. The slot-to-VA arithmetic is valid only while the
manifest table is ready, immutable, and bound to the exact root-set generation
captured by the aperture record.

The dedicated aperture lifecycle record must bind at least:
- candidate root physical address and candidate-root generation;
- sealed root-set generation and inherited firmware-root identity;
- manifest hash-table address, slot count, and occupied-page count;
- aperture virtual base and full 256 MiB extent;
- mapping policy (present, supervisor, read-only, NX, WB/PAT index zero);
- a manifest fingerprint or equivalent immutable-content check;
- lifecycle state distinguishing reserved, building, verified, and failed.

The record is not a PAGING_SPACE_MAPPING: that ledger describes a contiguous
physical extent, while these aliases intentionally map noncontiguous physical
pages. The aperture record is the authority for the sparse PA-to-slot mapping;
it must not be converted into a fabricated contiguous mapping row.

#### Reservation and installation serialization

The full aperture interval must be reserved against unrelated virtual mappings
before the first PTE is committed. The current guard registry only models one
unmapped AP stack guard page followed by its stack; it does not reserve an
arbitrary 256 MiB interval. Do not overload that AP-stack record or publish the
aperture without an equivalent range reservation.

A future generic reservation must be root-scoped, generation-bound, checked
against all existing mappings and reservations, and serialized by the shared
mutation lock. The aperture installer needs an explicit authorization token
that permits it to populate occupied hash slots inside its own reservation;
ordinary mapping requests must continue to reject the entire reserved interval.
The token must be checked by the planner and commit path, not trusted from a
caller-supplied owner integer alone.

#### Required reservation enforcement across planner, commit, and ledger

The current AP-stack guard check is called by the generic map planner and again
by the space-ledger registration path. The sparse aperture reservation must be
a separate root-scoped range registry; extending the AP-stack row would mix
incompatible ownership and extent semantics.

The enforcement path must be complete at all three boundaries:

1. **Planner:** after root/canonical-range validation and before target-page
   validation, reject every overlap with a reserved aperture unless the
   request carries the exact opaque reservation capability. The capability
   must match the registry row, target root, root generation, and one occupied
   hash slot's exact VA/PA pair. A caller-supplied owner ID or cookie is not a
   capability.
2. **Commit:** while holding the shared mutation lock, re-run the planner with
   the same capability, then revalidate the reservation row and generation
   immediately before the first page-table write. The commit path must reject a
   stale, released, failed, or differently rooted capability.
3. **Lifecycle ledger:** ordinary mapping registration must reject any overlap
   with the full aperture interval, including empty hash slots. The aperture
   registration path must be distinct from PAGING_SPACE_MAPPING, and must
   independently validate the capability and occupied-slot PA/VA relation.
   Unregistration/teardown must first prove every occupied alias absent and
   must never infer contiguity of the firmware table PAs.

The capability must be represented explicitly in both the edit-planner context
and the lifecycle operation context; it must not be smuggled through the
physical-page owner cookie. Zero capability means an ordinary mapping request.
The public structures and assembly ABI sizes must be updated deliberately,
with compile-time size assertions and source-contract tests for every caller.
The commit backend must not trust a capability copied only into a mutable plan:
it must compare the plan's root, VA, PA, and capability against the live
reservation registry under lock.

Reservation creation must run under IF=0 and the shared mutation lock. Before
publishing the reservation it must verify the complete 256 MiB interval is
canonical, does not overlap any existing reservation or lifecycle-ledger row,
and has no present translation in the candidate root at any 4-KiB slot. It
must bind the root generation and manifest identity. The reservation is
published only after all checks complete; every failure leaves it unpublished.
The registry itself needs bounded capacity, generation/seal validation, and
fail-closed corruption handling. Root teardown must remove only rows belonging
to that root while serialized and only after the root is proven inactive.

#### Independent sparse-range verification

Verification must cover all 65,536 slots, not only occupied entries:
- For an occupied PA+1 slot, independently walk the candidate root at
  aperture_base + slot * 4096 and require the exact PA, present, supervisor,
  read-only, NX, and WB/PAT-index-zero effective attributes.
- For an empty slot, require that no present translation exists at its VA.
- Require the number of occupied slots and successful exact translations to
  equal the manifest count; reject duplicate PAs, duplicate VAs, stale
  generations, malformed hash entries, and any unexpected leaf in the extent.

A partial installation or failed verification leaves the candidate root
unactivatable and the aperture lifecycle failed. Do not publish resolver
readiness, rebind root descriptors, or enable post-handoff mutation on that
path. Firmware table pages remain firmware-owned and are never reclaimed by
aperture teardown.

The aperture layout must be checked against all existing kernel mappings and
the direct-map window before any PTE is committed. Keep a manifest mapping
each table PA to its assigned VA. Do not infer an alias by arithmetic unless
the manifest and mapping have been independently validated.

### 3. Validate every alias while the kernel root is active

Before switching CR3, independently walk the candidate kernel root for every
manifest VA and require:
- the walk resolves to the exact manifest PA;
- the complete 4-KiB page is present and supervisor-only;
- the mapping is read-only, NX, and WB;
- no VA or PA duplicates create ambiguous aliases;
- the mapping is inside the reserved aperture and the aperture has no
  unexpected present leaves.

After the CR3 handoff, use a composite read-only table resolver:
- allocator-owned kernel-root table pages resolve through
  `direct_map_resolve_table`;
- inherited firmware-root table pages resolve only through the validated
  PA-to-VA manifest aperture.

The resolver must require that live CR3 names the activated kernel root,
reject unaligned/out-of-MAXPHYADDR pages, and return only complete 4-KiB
aliases. It must never fall back to the old identity address.

Preserve each descriptor's existing owner-validator callback and owner cookie.
Resolver/cookie pairs are root-specific: a firmware-root resolver uses the
firmware manifest, while the kernel-root resolver uses the allocator direct
map. Rebind them only under the shared mutation lock with IF=0, after all
candidate aliases have been independently verified.

### 4. Full closed-world scan is the activation gate

With the kernel root active and all retained descriptors rebound, run the
existing validate-only alias-guard operation across the entire sealed root
inventory. It must walk every retained root using the new resolver set and
original owner validators. Require success, nonzero per-root visit counts,
and a total within the bounded scan budget.

Only after that scan succeeds may a separate root-set state bit or generation
record declare post-handoff resolver readiness. Do not silently equate
`PAGING_ROOT_SET_FLAG_SEALED` with post-handoff resolver readiness; sealing
currently predates CR3 activation and does not prove post-switch reachability.

If any alias is missing, any resolver fails, or the full scan fails, leave
post-handoff mapping commits and unmap disabled and halt the one-way startup
path. Do not restore the firmware root and do not free or unregister any
firmware page-table page.

## Validation requirements

- Host reference model: enumerate a multi-level tree, deduplicate table pages,
  reject cycles and budget exhaustion, and distinguish complete coverage from
  root-only coverage.
- Memory ownership cases: accept only complete pages in one valid reserved
  LoaderData/BootServicesData descriptor; reject ConventionalMemory,
  RuntimeServices, MMIO, WB-ineligible, overlapping, partial, and wrapping
  extents.
- Aperture cases: reject alias collisions, noncanonical VAs, out-of-window
  leaves, writable/user/executable aliases, wrong physical translations, and
  incomplete 4-KiB coverage.
- Resolver cases: prove that the active kernel root resolves allocator pages
  through the direct map and firmware pages through the manifest; prove that
  no identity fallback is possible.
- Native OVMF/QEMU: emit explicit manifest page counts, aperture mapping
  counts, resolver-rebind status, and full-root-scan completion markers. Inject
  resolver failures and missing-page coverage and require fail-closed boot.
- Keep AP startup, SMP mutation/shootdown, generic lifecycle unmap of large
  direct-map leaves, and physical-hardware qualification out of scope.

## Non-goals

This milestone does not reclaim firmware table pages, free the old firmware
root, remove the firmware descriptor, or enable general mapping mutation.
Those operations require a separate ownership/lifecycle proof after the
full-tree resolver scan has passed.


## M182 aperture mapping capability gate

The aperture reservation token is carried in the existing
`PAGING_EDIT_CONTEXT.reserved` qword. It is not an owner cookie and is never
accepted as a substitute for the target-owner validator. A capability-bearing
commit context must also provide the corresponding `PAGING_SPACE_INFO *` in
`PAGING_COMMIT_CONTEXT.reserved`; ordinary commits require both fields to be
zero.

The planner accepts a reservation overlap only for a single 4-KiB leaf whose
virtual page is exactly the deterministic slot assigned to the supplied
physical page by the sealed manifest hash table. The only accepted leaf policy
is supervisor, read-only, NX, WB, with `PAGE_OWNER_PAGE_TABLE`. A 2-MiB leaf,
a different owner, writable/user/executable/cache-modified flags, a forged
token, a different root, or a VA/PA slot mismatch is rejected. All ordinary
requests continue to be denied throughout the complete reservation, including
empty hash slots.

Both commit backends revalidate the live reservation after all callbacks and
under the shared mutation lock immediately before their first PTE/link store.
That check binds the exact token to the current space generation, sealed
root-set pointer and generation, manifest hash-table address, occupied count,
and full-manifest fingerprint. The first authorized PTE commit atomically
moves the reservation from `RESERVED` to `BUILDING`; subsequent authorized
slots must use the same capability. `VERIFIED` is terminal for further
mapping.

This gate does not itself install all manifest slots, verify the completed
65,536-slot aperture, or rebind the resolver. The resolver-ready state and
post-handoff mutation remain disabled until a separate complete-aperture
verification and lifecycle transition succeeds.


## M182 complete-aperture verification gate

The production verifier accepts the sealed root-set record, its matching
PAGING_SPACE_INFO/PAGING_SPACE_CONTEXT pair, the exact reservation capability,
and a captured cache-policy snapshot. With interrupts disabled and the shared
mutation lock held, it validates inactive-root membership, root and space
generations, manifest identity, and BUILDING lifecycle state.

It walks all 65,536 virtual slots. Occupied entries must resolve to their exact
physical page as a 4-KiB leaf with Present, supervisor-only, read-only, NX,
and PAT index zero. PWT/PCD accumulated through every paging level and PAT at
the leaf must be clear, and the physical cache-policy snapshot must report WB.
Empty slots must return PAGING_ERROR_NOT_PRESENT. The occupied and absent
counts must exactly match the manifest and its complement, and the manifest
fingerprint and root generations are rechecked before publication.

The walk uses `paging_space_checked_table_resolver`, not the raw resolver,
so every intermediate page-table page still passes the configured ownership
validator. Only a complete successful pass transitions BUILDING to VERIFIED.
Any failure after the exact row is identified transitions it to FAILED while
preserving the full-range exclusion. FAILED, RESERVED, and BUILDING rows block
root activation. Both activation preflight and the locked pre-CR3 handoff
require every reservation belonging to the candidate root to be VERIFIED.
## M182 sealed-manifest alias-guard verification mode

The alias-guard callback operation `4` performs a full root-inventory scan
against the already published manifest. Unlike the inventory-rebuild operation,
it does not clear, add to, or republish the hash table. Every table page reached
while scanning every root must already resolve through
`paging_alias_manifest_find`; the callback then validates the complete
manifest table and confirms the root-set generation is unchanged. This mode
is intended for the resolver-rebinding gate after the aperture has reached
`VERIFIED`, so the target root can be scanned through its provisional
read-only aperture resolver without invalidating the manifest it depends on.


## M182 verified aperture table resolver

`paging_aperture_table_resolver(table_pa, resolver_context)` is a read-only
resolver callback for the verified aperture. It accepts only a 4-KiB PA in
the sealed manifest, requires the exact root-set/root/manifest generations and
capability, and returns the deterministic VA assigned to that manifest hash
slot. A provisional `VERIFYING` context is accepted only while the current
CPU owns the shared mutation lock; a `BOUND` context is accepted after the
alias-guard binding transaction completes. The callback serializes registry reads against release/compaction. All paths
require IF=0; a BOUND lookup borrows the mutation lock only when the current
CPU is its verified owner, otherwise it acquires and releases the lock itself.
A VERIFYING lookup must borrow the current CPU's already-owned lock. The
callback revalidates registry state and re-finds its row before returning, so
unrelated registry compaction cannot leave it using a stale row pointer.


## M182 atomic resolver binding transaction

After paging_aperture_verify publishes the exact reservation as VERIFIED, call paging_aperture_bind_root_resolver with:

- RDI: sealed PAGING_ROOT_SET_INFO *;
- RSI: target PAGING_SPACE_INFO *;
- RDX: matching PAGING_SPACE_CONTEXT *;
- RCX: exact reservation capability;
- R8: caller-owned 64-byte PAGING_APERTURE_RESOLVER_CONTEXT *;
- R9: current CACHE_POLICY_INFO * snapshot;
- stack argument 7: initialized PAGING_ALIAS_GUARD_CONTEXT * for the same root set.

The binder requires IF=0 and acquires the shared mutation lock. It revalidates the live space generation, root physical address, sealed root inventory, manifest fingerprint, exact VERIFIED row, and inactive descriptor. The descriptor's original table resolver/cookie and owner validator/cookie must match the supplied space context. The resolver, cache-policy, and mutable guard contexts must be pairwise disjoint. Each caller record is independently checked against the space records, root-set header, and the full root-descriptor allocation (`capacity * PAGING_ROOT_DESCRIPTOR_size`), not merely the populated descriptor count. The resolver context, cache-policy snapshot, and mutable guard context are also checked against the 16-entry construction-sidecar array, in addition to the aperture registry rows/state, manifest hash/readiness/generation storage, and mutation-lock state. The guard and cache snapshot are checked against each other because operation 4 reads one while mutating the other.

The binder publishes a provisional VERIFYING resolver context and swaps only the target descriptor's resolver/cookie pair while retaining the same lock. It then invokes alias-guard operation 4, which borrows that lock and scans the complete sealed root inventory against the existing manifest. The provisional resolver is usable only by that lock owner during this scan. On success, the context transitions to BOUND and the descriptor remains rebound. On any scan or final validation failure, the original resolver/cookie pair is restored and the provisional context is invalidated before the lock is released. The descriptor's table-owner validator and owner cookie are never replaced.

The 64-byte resolver context retains the live PAGING_SPACE_INFO *; every resolver call checks the current root physical address and space generation, not just the reservation's captured generation. All resolver calls require IF=0. The caller-owned context must remain valid until its root descriptor is unregistered.


## Address-space activation integration

After address_space_build_seal has registered the inactive root, call
address_space_build_prepare_activation to complete the transition audit and
seal the candidate PAGING_SPACE_INFO. Then reserve the aperture with
paging_aperture_reserve and populate its manifest table mappings through the
aperture-authorized paging commit path. The sparse aperture is reserved only
when all slots are initially absent; its existing page-table hierarchy must
already be represented in the sealed manifest. Because reservation requires
the paging-space seal and population follows reservation, these operations
must remain separate ordered calls rather than one combined prepare-and-bind
routine.

Before the CR3 handoff, call address_space_build_bind_aperture_resolver with
the root set, sealed space records, reservation capability, persistent
resolver context, live cache-policy snapshot, and alias-guard context for that
exact root set. The integration gate first checks the guard/root-set identity,
then calls paging_aperture_verify to validate all 65,536 aperture slots and
transition BUILDING to VERIFIED. Only after that succeeds does it call
paging_aperture_bind_root_resolver, which performs the provisional VERIFYING
publication and full operation-4 root inventory scan described above.

A failed bind leaves the row VERIFIED and the descriptor's original
resolver/cookie intact, so the caller can correct the binding inputs and retry.
The resolver context must remain stable until descriptor unregister. The cache
snapshot and alias-guard context need remain valid through this synchronous gate
only. The caller must not activate the root until this gate succeeds.


## M182 activated aperture resolver lifecycle

The aperture resolver remains bound to the candidate root descriptor across the
firmware-to-kernel CR3 handoff. A BOUND lookup is accepted either while that
candidate is still the exact VALID|INACTIVE descriptor, or after activation
only when it is the exact VALID|ACTIVE|KERNEL_COVERED descriptor. The resolver
validates the sealed root-set structure, finds the descriptor by the context's
root physical address, verifies that the descriptor's resolver and cookie are
the exact aperture resolver/context pair, and on the activated path validates
the descriptor's captured architectural snapshot against live CR0, CR4, EFER,
and CR3. RETIRING and DESTROYED spaces are always rejected. VERIFYING remains
restricted to the bind transaction's already-owned lock and inactive candidate.

Immediately before the CR3 point of no return, activation calls
`paging_aperture_validate_activation_locked` while holding the global mutation
lock with IF=0. It verifies the exact inactive descriptor, BOUND resolver
context, space identity and generation, root-set generation, manifest
generation/hash/count, capability, and exact VERIFIED reservation row. A
missing or stale tuple blocks activation before CR3 changes.

Root-set generation denotes inventory membership/identity and invalidating
lifecycle changes (registration, retirement, and unregister/finalize). The
activation handoff only swaps ACTIVE/INACTIVE flags on existing descriptors;
it does not change inventory membership, table pages, or manifest membership,
so it does not advance root-set generation. The separate
`PAGING_SPACE_INFO.activation_generation` records the handoff. This preserves
the reservation/context/manifest generation tuple without an unlocked repair
or manifest rebuild after CR3.

The host source-contract suite asserts the activation gate ordering, exact
descriptor/cookie identity, active architectural snapshot validation, and
generation-neutral handoff. These checks are not native assembly/link or
OVMF/QEMU runtime evidence; those validation gates remain mandatory.

## Sealed root-inventory manifest refresh

The initial firmware-root inventory scan (alias-guard operation 3) builds the
manifest and seals the root set. Registering the inactive candidate root then
advances the root-set generation. The original manifest is consequently stale
and cannot authorize aperture reservation. Alias-guard operation 4 is
validate-only and must continue to reject that stale generation.

Alias-guard operation 5 performs a serialized rebuild for an already sealed
inventory. It acquires the global mutation lock with IF=0, requires the exact
COMPLETE|SEALED flags, invalidates the old manifest only after lock acquisition,
and traverses every root in manifest-build mode. It rechecks the captured root
set generation after traversal and publishes the new manifest generation and
ready flag only after the full scan succeeds. The operation never clears or
changes the root-set lifecycle flags. A failed scan leaves the manifest
unavailable, so aperture reservation remains fail-closed.

The boot path invokes operation 5 after candidate registration and successful
address_space_build_prepare_activation, before root-activation preflight. This
refresh includes the candidate root's complete table hierarchy and binds the
manifest to the current root-set generation. Aperture reservation and
verification must use that refreshed generation.


## Activation-generation sequencing constraint

`address_space_build_bind_aperture_resolver` is documented and implemented as a post-`address_space_build_prepare_activation` operation. The preparation routine publishes an activation report containing `PAGE_ALLOCATOR_INFO.generation`; its idempotent revalidation requires that generation to remain exactly unchanged. `paging_commit_map_4k_full` can allocate intermediate page-table pages for missing aperture hierarchy and therefore mutate the allocator generation.

Consequently, mapping aperture leaves after preparation is safe only when the entire aperture page-table hierarchy already exists and every leaf commit is allocation-neutral. The current entry path does not establish that prerequisite, and no current boot-path proof demonstrates it. If full commit allocates after preparation, the next activation-readiness check must reject the stale report. Do not bypass this by weakening the generation comparison or by silently refreshing the report.

Required integration design: either provide and validate an allocation-neutral prebuilt aperture hierarchy before the readiness snapshot, or introduce an explicit aperture-build phase whose allocator generation and ownership changes are incorporated into the final activation proof. Then bind/verify and activate against that final immutable snapshot. Until one of those paths exists and is tested, the post-handoff aperture is not integrated into `kernel/entry.asm`.



## Sealed-aperture allocation ordering

The current API ordering has a hard dependency cycle for an aperture that needs new page-table pages:

- `address_space_build_prepare_activation` requires the existing build seal and boot-map install record to match the allocator's current generation; it then calls `paging_space_seal_for_activation`, setting `PAGING_SPACE_FLAG_SEALED`.
- `paging_aperture_reserve`, `paging_aperture_authorize_plan`, and `paging_aperture_authorize_commit` require that sealed paging-space flag.
- `paging_commit_map_full` can allocate missing intermediate table pages through the allocator callback. Those allocations change allocator state after the generation snapshot and invalidate the readiness report; the prepare routine's idempotent path rejects the changed generation.
- The bind gate runs after reservation and complete-aperture verification, so it cannot move the allocation earlier by itself.

Therefore this is more than a call-order adjustment. If any aperture mapping requires new hierarchy pages, the current contracts provide no valid sequence: allocation must happen after the space is sealed, but activation preparation seals it only after requiring allocator generation stability. A pre-existing, fully populated hierarchy could avoid the allocation edge, but the boot path does not prove such a hierarchy exists.

A correct architectural fix needs an explicit two-phase activation lifecycle: a pre-seal stage that can reserve and authorize construction against the build-sealed inactive root, followed by an allocation/ownership-complete final readiness stage that revalidates the entire build, direct/boot map snapshots, root inventory, manifest, alias policy, and allocator generation before sealing `PAGING_SPACE_INFO`. Do not merely refresh the allocator generation or relax the sealed-space requirement; both would discard existing proof obligations.

## Boot-path status correction

`kernel/entry.asm` does call `address_space_build_prepare_activation` during firmware-backed startup, performs the root-set metadata preflight, and defers the actual `paging_root_set_activate_kernel_root` CR3 handoff until `kernel_idle`. What remains absent is the aperture lifecycle: there is no reservation, authorized aperture population, bind-gate call, or post-handoff sparse-aperture resolver walk. The existing post-handoff walk still uses `direct_map_resolve_table`.



## Distinct build authorization state required

The two relevant seals are different states and must not be conflated:

- `ADDRESS_SPACE_BUILD_FLAG_SEALED` is published by `address_space_build_seal` after the build's direct-map and boot-map checks and root registration.
- `PAGING_SPACE_FLAG_SEALED` is published later by `paging_space_seal_for_activation` during `address_space_build_prepare_activation`. Aperture reservation, authorization, and verification currently require this second state.

Consequently, the aperture APIs cannot be moved before final activation preparation by changing call order alone. The build seal is present, but the paging-space activation seal is not. Conversely, waiting for the paging-space seal makes any allocating aperture commit invalidate the allocator-generation snapshot used by activation readiness.

The follow-up design in [issue #70](https://github.com/Aurum15-gif/Project-Assembly/issues/70) therefore requires a dedicated, capability-bound build authorization state (or equivalent record), published only after validating the exact sealed build context, candidate root, root-set descriptor, and manifest identity. Aperture-specific operations may consume that authority; ordinary mapping, unmap, teardown, root activation, and SMP paths must not. Final activation readiness must account for every authorized aperture allocation and ownership mutation, repeat the full proof, and atomically transition to the immutable paging-space activation seal while revoking build authority.

This state is a required future API design, not an implemented feature of this PR. Do not infer that `ADDRESS_SPACE_BUILD_FLAG_SEALED` currently authorizes aperture operations.


## Reservation-scoped build authority

Prefer a reservation-scoped capability in the aperture registry over a new general-purpose `PAGING_SPACE_INFO` mutation flag. The registry row already binds the root physical address, root-set pointer/generation, root generation, manifest fingerprint/count, aperture interval, and opaque token. The two-phase implementation should bind the exact build context and build-info sealed generation, plus the allocator baseline, to that reservation (or to a separately bounded capability record).

Only the aperture-specific commit authorization path may consume this capability. It must match the commit's candidate root, space record, edit context, manifest PA/slot, and reservation token against the same row and revalidate that the bound build context remains sealed/current. Generic mapping registration, unmap, teardown, root activation, and SMP paths must continue to reject an unsealed candidate. This avoids widening the meaning of existing paging-space flags.

The final allocator proof cannot be only a generation delta. A delta says that allocator state changed, but does not identify which page-owner records or page-table links caused the change. Final readiness must account for the exact newly claimed intermediate table pages, validate their ownership and links into this candidate root/aperture hierarchy, and reject unrelated allocator mutations. Preserve the original boot-map/build generation as the baseline; do not rewrite it to the final value.

This is a design recommendation for issue [#70](https://github.com/Aurum15-gif/Project-Assembly/issues/70), not implemented behavior. The ABI comments in `include/address_space_build.inc` now describe the corrected lifecycle and explicitly distinguish the build seal, final paging-space seal, and pre-activation bind gate.


## Existing intermediate-table allocation journal

The current implementation has a reusable but incomplete journal mechanism. `PAGE_ALLOCATOR_TABLE_ALLOC_COOKIE` points to a caller-owned PA array and tracks capacity/count. `page_allocator_mapping_table_allocate` appends each successful page-table allocation; `page_allocator_mapping_table_release` removes only the last entry (LIFO rollback). `paging_commit_map_4k_full` can allocate up to four intermediate tables per commit. `page_allocator_validate_table_owner_claim` can validate an exact page-table owner claim while the global mutation lock is held.

A two-phase aperture builder can use the existing `PAGE_ALLOCATOR_TABLE_ALLOC_COOKIE` itself as its persistent reservation journal; a second journal ABI is not inherently required. The cookie already binds the allocator-info pointer, caller-owned PA array, capacity, and count. `page_allocator_mapping_table_allocate` appends each successful `PAGE_OWNER_PAGE_TABLE` allocation. `page_allocator_mapping_table_release` accepts only the last recorded PA, releases that owner claim, decrements the count, and clears the slot. The full commit backend uses the paired release cookie when rolling back a failed transaction. For this allocator implementation, the reservation sidecar must also require `PAGING_TABLE_ALLOC_CONTEXT.allocate_cookie` and `.release_cookie` to point to the same exact `PAGE_ALLOCATOR_TABLE_ALLOC_COOKIE`; the callback ABI exposes them separately, and a mismatched release cookie cannot unwind the allocator's appended tail entry. Bind the callback function identities as well as the cookie pointer in the sidecar. Therefore a dedicated cookie/array per aperture reservation can be shared across its slot commits: successful commits leave entries retained, while a failed commit unwinds only its own most-recent allocations in LIFO order. It must not share a cookie with unrelated direct-map or smoke allocations. The capacity limit is 256 entries (`PAGE_ALLOCATOR_MAPPING_MAX_TABLES == PAGE_ALLOCATOR_MAX_OWNERS == 256`), not four. The manifest is bounded at 32,768 table pages, which occupy at most 128 MiB of the 256-MiB aperture. With sequential 4-KiB slots, the worst-case five-level hierarchy needs at most 64 PT pages plus three intermediate ancestors (the root already exists), so the current 256-entry cookie has capacity headroom. This arithmetic is a structural bound; the final proof must still validate the actual walk and journal contents. Under serialization, final readiness must validate each journaled PA as aligned, unique, still covered by exactly one page-table owner claim, and reachable as an intermediate table in the independently walked aperture hierarchy. It must also detect unjournaled new page-table owner claims in the build interval. 

The source-contract suite now checks this reusable journal substrate: cookie fields, append-on-allocation, LIFO-only release/decrement/clear, and the full backend's release-cookie rollback path. This verifies the substrate's source shape only. It does not implement the reservation sidecar, prove journal-array storage disjointness, establish successful-commit persistence in a runtime test, or prove table-page reachability/ownership at final readiness.

The existing journal is not sufficient by itself: it records allocated PAs, but does not prove root/manifest association or hierarchy reachability. Failed-commit rollback must leave no stale journal entries; successful entries must remain until the final proof transfers them into readiness evidence.


## Commit-policy context plumbing blocker — resolved narrowly

The earlier source audit found that the full commit backend requires a nonzero `PAGING_COMMIT_CONTEXT.reserved` pointer paired with a nonzero aperture token in `PAGING_EDIT_CONTEXT.reserved`, while `paging_mapping_policy_validate` rejected every nonzero reserved pointer. That specific pointer-plumbing conflict was resolved narrowly in commit `183b7d804347caa66fd797a4bccf8afca62a6fc8`.

The policy validator now accepts the paired pointer only when it is aligned, `reserved2` remains zero, the paired edit-context pointer is aligned and range-safe, and the edit context carries a nonzero aperture capability. Ordinary commits retain the zero-reserved-pointer path. This check is context-shape plumbing only; it does not authenticate the token, authorize construction, or replace either aperture authorization gate.

The independent lifecycle and construction-authority blockers remain. In particular, the current pre-allocation call to `paging_aperture_authorize_plan` validates the exact reservation slot/manifest mapping but does not validate the build-context sidecar, build-generation snapshot, or persistent allocation journal. The sealed-only `paging_aperture_authorize_commit` remains required immediately before publication.

## Separate construction authorization from final commit authorization

The paired context-pointer conflict can be narrowed without weakening ordinary mapping validation: `paging_mapping_policy_validate` may accept a nonzero `PAGING_COMMIT_CONTEXT.reserved` only when the associated `PAGING_EDIT_CONTEXT.reserved` carries the aperture capability, while retaining strict zero-reserved checks for ordinary mappings. This conditional acceptance is only plumbing; it is not authorization.

The existing `paging_aperture_authorize_commit` is explicitly a final-publication gate. It requires `PAGING_SPACE_FLAG_SEALED`, validates the exact registry row/capability and space generation, and is called after the full-commit backend's allocation/alias callbacks. It therefore cannot authorize construction of missing hierarchy levels in an unsealed build candidate.

The implementation needs two distinct gates:

1. **Construction gate, before allocator callbacks:** under IF=0 and the shared mutation lock, validate the exact reservation row/token, candidate root/root-set identity, build context and build-info sealed generation, manifest fingerprint/count, aperture slot/PA, build-phase state, and reservation-scoped allocation journal. The capability must authorize only the exact aperture mapping and the table allocations attributable to it. Recheck after any callback that can mutate relevant state.
2. **Final commit gate, immediately before PTE/link stores:** retain the existing sealed-space checks and require the completed readiness proof. The final gate must reject any build-phase capability and accept only the transitioned final reservation state.

Do not repurpose the existing sealed-only authorizer to accept unsealed candidates. Do not rely on the mapping-policy gate's pointer-shape check as proof of capability validity. The full-commit backend should invoke the construction gate before the first allocator callback, while preserving the final policy and sealed-authority checks before publication. Failed commits must roll back their per-transaction allocations; only successfully linked aperture tables enter the persistent reservation journal.

## Capability token representation and bounded build-authority storage

The current `PAGING_APERTURE_ROW.capability` is an integer token checked against `paging_aperture_token_counter`; it is not a pointer. Do not reinterpret it as a capability-record pointer. `PAGING_APERTURE_ROW` is exactly 96 bytes and its only spare storage is a 32-bit reserved field, so inserting multiple build-context pointers directly would change the row ABI and every registry stride.

Preferred representation for the construction phase is a separate bounded sidecar record indexed by the same registry row (or keyed by the exact integer token plus root PA). The sidecar should bind: exact token; exact row/root PA and root-set pointer/generation; exact `ADDRESS_SPACE_BUILD_CONTEXT *` and `ADDRESS_SPACE_BUILD_INFO *`; `ADDRESS_SPACE_BUILD_INFO.sealed_generation`; exact `PAGING_SPACE_INFO *` and baseline generation; manifest generation/hash/count; and the reservation-scoped persistent allocation journal pointer/capacity/count. The sidecar has its own explicit valid/building/revoked state and reserved-field checks. It must be initialized and retired atomically with the row under the shared mutation lock, and registry validation must reject orphaned, duplicate, mismatched, or stale sidecars. Because `PAGING_APERTURE_MAX_RESERVATIONS` is fixed at 16 and the aperture row registry is already statically bounded, prefer a parallel 16-entry sidecar array indexed by the exact row index. Do not allocate sidecar metadata through the page-table allocator being journaled. Registry validation must enforce a one-to-one relationship: an unused row has an all-zero sidecar; RESERVED/BUILDING construction rows have exactly one BUILDING sidecar; final VERIFIED/BOUND rows have no live construction authority after readiness transfer. Token and root PA must both match at every lookup, so row-index reuse cannot revive a stale token.

The integer token remains opaque to callers and remains the lookup key; no pointer is exposed through it. The ABI scaffold now defines a 160-byte `PAGING_APERTURE_BUILD_SIDECAR` carrying the token/root/root-set identity, build and paging-space snapshots, manifest identity, journal storage/count/capacity, and paired allocate/release callback and cookie identities. A parallel 16-entry BSS array is reserved beside the row registry. The current registry code enforces a fail-closed scaffold boundary: reservation refuses a nonzero sidecar in the next reusable slot, registry validation rejects any live row whose parallel sidecar is nonzero, and release compacts the parallel slot with its row before clearing the vacated tail. Source-contract tests cover these checks. This protects against stale or accidentally populated metadata, but deliberately does not create construction authority or support nonzero sidecar states. This is storage/ABI scaffolding only: entries remain zero and no reserve, validate, commit, verify, or release path populates or consumes them yet. The sidecar is construction-only and is revoked after the final readiness proof. The existing 96-byte row ABI and sealed-only final commit authorizer can therefore remain unchanged unless a separately justified row extension is required.

In the full commit backend, the earliest safe construction-authority check is after acquiring/confirming ownership of the shared mutation lock and validating immutable context/plan ranges, but before the first `PAGING_TABLE_ALLOC_CONTEXT.allocate_page` callback. Revalidate the same reservation/build snapshots after callbacks and before publication. The existing final authorizer remains the final sealed-space check. A successful commit must append the newly linked table pages to the persistent sidecar journal; failed commits must roll back allocations and leave journal count unchanged.


## Exact full-commit insertion point for construction authorization

The full backend already acquires `paging_global_mutation_lock`, regenerates and compares the complete plan under the lock, validates ownership of the candidate root and existing parent, and verifies the parent's writable alias before entering `.full_allocate_loop`. The first allocator callback occurs inside that loop. The reservation-scoped construction gate should be inserted after the existing-parent writable-alias verification succeeds and immediately before the comment `Allocate/verify/zero every missing child table` / label `.full_allocate_loop`. This point has the final immutable plan and lock ownership, but precedes every allocator callback and table-page side effect.

The construction gate must independently validate that the plan VA/PA/map flags are the exact manifest slot mapping for the reservation, not merely that the edit context contains a token. It must validate the sidecar and row together, confirm the build candidate remains inactive and in the permitted build phase, and snapshot the sidecar journal count. After callbacks, the existing policy gate and final sealed authorizer remain required before link publication. If callbacks can mutate the build/allocator state, compare the captured build and allocator snapshots again before publication; do not convert the final sealed authorizer into an unsealed authorizer.


## Reuse the existing exact-plan aperture validator for the pre-allocation gate

The source already provides `paging_aperture_authorize_plan(edit_context, VA, PA, map_flags, length)`. It validates the opaque token against the exact candidate-root registry row, accepts only RESERVED/BUILDING state, checks manifest generation/hash/count and virtual-address width, and verifies the exact PA-to-slot mapping. The sealed-only `paging_aperture_authorize_commit` calls this helper at final publication. A construction implementation should reuse this validator at the identified pre-allocation insertion point rather than duplicate its slot/manifest logic.

This helper is necessary but not sufficient for the complete construction capability: it does not bind the exact `ADDRESS_SPACE_BUILD_CONTEXT`, `ADDRESS_SPACE_BUILD_INFO.sealed_generation`, `PAGING_SPACE_INFO` pointer/generation baseline, or allocator journal. The token-keyed sidecar remains necessary to prove those build-lifecycle facts. The pre-allocation gate should first validate the sidecar/build snapshot, then call `paging_aperture_authorize_plan` for the exact immutable plan. The final sealed authorizer must still repeat the exact-plan check immediately before publication.

The separate policy plumbing issue remains: `paging_mapping_policy_validate` currently rejects every nonzero `PAGING_COMMIT_CONTEXT.reserved`, while the full backend's aperture ABI requires it to point to the paired `PAGING_SPACE_INFO`. A narrowly scoped exception may accept that pointer only when `PAGING_EDIT_CONTEXT.reserved` is nonzero; ordinary commits must continue to require both reserved fields to be zero. This exception does not grant authority and must not bypass the construction-sidecar check or final sealed authorizer.


## Narrow mapping-policy reserved-pointer plumbing implemented

`paging_mapping_policy_validate` now permits a nonzero `PAGING_COMMIT_CONTEXT.reserved` only when it is aligned, the paired edit-context pointer is aligned and range-safe, and that edit context carries a nonzero opaque aperture capability. `reserved2` remains strictly zero. Ordinary commits with a zero pointer retain the existing path. This does not validate the capability or grant construction authority: the existing sealed `paging_aperture_authorize_commit` remains mandatory immediately before publication. A source-contract regression checks the conditional pairing and retained final gate. The separate pre-allocation construction gate and token-keyed sidecar remain unimplemented.


## Exact-plan pre-allocation gate added to the full commit backend

`paging_commit_map_4k_full` now detects aperture mode from the already validated nonzero edit-context capability and calls `paging_aperture_authorize_plan` after the existing-parent writable-alias proof and before entering `.full_allocate_loop`. It passes the immutable plan's exact VA, PA, map flags, and one-page length. Failure exits before allocator callbacks. The existing `paging_aperture_authorize_commit` remains after all callbacks and before publication, preserving the final sealed-space revalidation. A source-contract test checks the arguments, ordering before the allocation loop, and retention of final authorization.

This is a useful two-point exact-plan check, but it is not the complete construction-authority design. The early check validates reservation/token/manifest slot only; it does not yet validate a token-keyed sidecar binding the build context, build-info sealed generation, paging-space baseline, or persistent allocator journal. It must not be described as full build-context authorization or proof that allocated table pages are journaled and reachable.
