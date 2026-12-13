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

The integer token remains opaque to callers and remains the lookup key; no pointer is exposed through it. The ABI scaffold now defines a 184-byte `PAGING_APERTURE_BUILD_SIDECAR` carrying the token/root/root-set identity, build and paging-space snapshots, manifest identity, journal storage/count/capacity, allocator identity and generation baseline, retained `PAGING_SPACE_CONTEXT` identity, and paired allocate/release callback and cookie identities. A parallel 16-entry BSS array is reserved beside the row registry. The current registry code enforces a fail-closed scaffold boundary: reservation refuses a nonzero sidecar in the next reusable slot, registry validation rejects any live row whose parallel sidecar is nonzero, and release compacts the parallel slot with its row before clearing the vacated tail. Source-contract tests cover these checks. This protects against stale or accidentally populated metadata, but deliberately does not create construction authority or support nonzero sidecar states. This is storage/ABI scaffolding only: entries remain zero and no reserve, validate, commit, verify, or release path populates or consumes them yet. The sidecar is construction-only and is revoked after the final readiness proof. The existing 96-byte row ABI and sealed-only final commit authorizer can therefore remain unchanged unless a separately justified row extension is required.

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

## Reservation-phase prerequisite for the two-phase builder

A further lifecycle constraint must be resolved before a sidecar bind routine can be safely integrated. The current `paging_aperture_reserve` path requires `PAGING_SPACE_FLAG_SEALED` and rejects `EVER_ACTIVATED`, `RETIRING`, and `DESTROYED`. In contrast, `address_space_build_prepare_activation` requires the allocator generation to equal the build seal and then seals `PAGING_SPACE_INFO`. Any aperture table allocation before that routine changes the allocator generation, so the current reservation API cannot be used to establish construction authority in the required pre-activation phase.

Do not weaken the existing reservation entry point by accepting an unsealed space without an exact build-context binding. The next lifecycle implementation needs an explicit build-reservation API (or an equivalent atomic extension) that validates the build-sealed `ADDRESS_SPACE_BUILD_CONTEXT`/`ADDRESS_SPACE_BUILD_INFO`, inactive root-set descriptor, paging-space identity/generation, manifest snapshot, allocator identity/generation, and dedicated table-allocation cookie before publishing the row and sidecar under the shared lock. It must also validate the persistent journal and paired allocate/release callback/cookie identities. The existing sealed reservation/verify/bind path should remain available for its current post-activation-seal role.

This means the first functional construction milestone is not merely populating the sidecar: it must establish a safe pre-seal reservation transition and a clearly defined state progression. Only after that contract exists should the full-commit pre-allocation gate consume the sidecar. The checked-in 184-byte declaration is still storage-only; the publisher, lifecycle validator, and runtime consumers remain unimplemented.

## Construction sidecar allocator baseline binding

The bounded construction sidecar now carries both the exact
`PAGE_ALLOCATOR_INFO *` identity and its 64-bit allocator-generation snapshot.
The callback cookie must name that same allocator, and final readiness compares
the live allocator generation with the captured baseline plus the cookie's
cumulative successful allocate/release callback count. This keeps rolled-back
allocations visible in the generation reconciliation while the retained
`table_count` remains the separate list of pages that must pass ownership and
hierarchy-reachability checks.

The checked-in sidecar ABI is now 184 bytes, including the retained `space_context` pointer at offset 176. It remains a storage-only declaration. The 96-byte aperture row and integer capability
token remain unchanged. This is ABI and source-contract groundwork only: no
sidecar lifecycle path currently publishes or consumes the allocator binding,
and no final readiness proof is implemented by this change.


## Reference-model readiness transition

The host reference model now treats slot verification and construction readiness as separate transitions. `verify_aperture_slots` may establish only the verified mapping state. A distinct `finalize_aperture_build` transition publishes the model's READY state only when the allocator generation delta exactly matches the cumulative successful callback mutation count and the newly claimed table-owner pages exactly equal both the retained journal and the independently supplied reachable-page set. A failed reconciliation moves the model to a terminal failed state; a second finalization attempt is rejected.

This is test-model behavior, not kernel behavior. The kernel still lacks the build-specific pre-activation reservation, persistent journal binding, and final readiness publisher. The model does not close those implementation gaps or establish runtime correctness.


## Confirmed build-seal and allocator-callback contracts

The implementation audit narrows the pre-activation reservation point. `address_space_build_seal` first verifies the completed direct-map and boot-map build, registers or validates the inactive root descriptor, then records `ADDRESS_SPACE_BUILD_INFO.sealed_generation` and sets `ADDRESS_SPACE_BUILD_FLAG_SEALED`. It does not call `paging_space_seal_for_activation` or set `PAGING_SPACE_FLAG_SEALED`. The later `address_space_build_prepare_activation` path requires the paging-space flags to be exactly VALID plus TLB-flush-required before it calls `paging_space_seal_for_activation`. Therefore the safe construction interval is after the build seal/root registration and before activation preparation's paging-space seal.

The existing table callback cookie is 32 bytes and carries allocator identity, a bounded page array, retained-page count, validity flags, and a cumulative mutation counter. The allocate callback increments the mutation counter only after a successful allocator claim, then appends the page to the retained array. The release callback is LIFO, requires the exact last retained page, performs the allocator release, increments the mutation counter after success, decrements the retained count, and clears the vacated entry. Both callbacks reject a saturated mutation counter before mutating. This provides a suitable callback primitive for an aperture-specific persistent journal, but the current cookie is caller-owned callback state and is not yet bound into the aperture sidecar or build context.

Source-contract regression tests now pin the distinction between build seal and paging-space activation seal, and pin the callback counter/journal semantics. These checks constrain existing code; they do not implement the new pre-activation reservation, persistent journal lifetime, or final readiness verifier.


## Required kernel API split for the pre-activation builder

The confirmed construction window still cannot use the current sealed reservation/commit/verify APIs unchanged. The required implementation should be split into three explicit build-authorized operations, with the existing sealed operations retained:

1. **Build reservation/bind.** A new entry point should accept the exact `ADDRESS_SPACE_BUILD_CONTEXT *`, root-set and paging-space records already reachable from it, aperture base, persistent sidecar storage, and a dedicated `PAGE_ALLOCATOR_TABLE_ALLOC_COOKIE *`. Under the shared paging lock with interrupts disabled, it must validate the build context's VALID flag and zero reserved field; the exact build-info flag set including SEALED and LEDGER_OK; nonzero build sealed generation and root physical; the same target root in direct-map, boot-map, paging-space, and inactive root descriptor; root-set generation and descriptor membership; paging-space flags exactly VALID plus TLB_FLUSH_REQUIRED (not PAGING_SPACE_FLAG_SEALED); and current allocator identity/generation equal to the completed build snapshot. It must validate the cookie's allocator identity, empty bounded journal, valid flags, and exact allocate/release callback pair and shared cookie before publishing the row and sidecar atomically. The cookie's cumulative `mutation_count` must be exactly zero at reservation time: the proposed 184-byte sidecar stores the allocator-generation baseline but has no separate mutation-counter baseline, so Phase B's `allocator_generation == baseline + mutation_count` equation is valid only from a zero-based cookie. A cookie that has been used and rolled back is not reusable for a new reservation, even when its retained-page journal is empty. It must reject overlap/aliasing among caller-owned records and persistent journal storage.

2. **Construction commit authorization.** The full commit backend must retain its existing exact-plan pre-allocation gate, but in aperture build mode it must additionally resolve the row's sidecar by capability and validate the exact build-context/build-info/space/root-set/allocator identities and captured generations. After callbacks and before any PTE publication, a separate build-mode final gate must revalidate those identities, prove that the allocator generation delta equals the cookie's cumulative successful callback count without overflow, and reconcile callback journal state. It must not call the sealed-only final authorizer for this build-mode branch; ordinary sealed reservations must continue through that existing authorizer unchanged. A failed callback or stale snapshot must roll back through the paired release callback and leave the reservation failed, not partially authorized.

3. **Pre-seal verification and readiness publication.** A build-mode verifier must walk every aperture slot while the candidate is still unsealed, require exact RO/supervisor/NX/WB translations for occupied manifest slots and absence for every other slot, and revalidate the manifest/root/build snapshots. A distinct final readiness operation must then prove: allocator generation equals baseline plus cumulative successful callback mutations; every baseline page-table owner remains owned; newly claimed PAGE_OWNER_PAGE_TABLE pages exactly equal the persistent retained journal; every journal page is uniquely owned and independently reachable from the candidate root; and the paging-space mapping ledger, root inventory, alias/cache policy, and build seal remain unchanged except for the explicitly authorized aperture edits. Only then may it publish READY/revoke construction authority. Activation preparation must consume this proof and accept the reconciled allocator generation without rewriting the original build-seal baseline. The existing post-seal aperture verifier and resolver binder remain the later verification/bind gates.

The proposed `PAGING_APERTURE_BUILD_SIDECAR` has fields for most of these identities and callback/journal values, but no kernel code currently establishes or consumes this contract. The callback cookie's caller-owned storage must remain live and immutable except for its callback-maintained journal fields through readiness publication; the sidecar must be the authoritative binding, not an unchecked caller pointer passed anew on each map.

This is the implementation contract derived from the current source layout, not an implemented API. In particular, the allocator generation check in activation preparation currently requires equality with the original build seal, so issue #70 still requires an explicit activation-readiness integration rather than simply adding a READY flag to the sidecar. The host reference model now issues an activation-readiness proof only after the aperture lifecycle reaches `ready` and the generation handoff predicate passes. The proof is one-shot: consumption rechecks that the boot-map generation and readiness baseline remain equal to the original build-sealed generation, checks the pre-seal live allocator generation against that baseline plus cumulative callback mutations, and requires the allocator generation observed after paging-space sealing to be unchanged. The model also binds proof generation and mutation fields back to issuer-held Phase-B evidence and records consumption in the issuer lifecycle, so resetting the proof object's public `consumed` flag cannot replay it. Because the Python lifecycle and proof objects remain mutable, this is regression-model behavior rather than an unforgeable authority boundary; the kernel implementation must keep the corresponding state in protected token-keyed sidecar storage under the mutation lock. Regression cases reject issuance before Phase B, silent baseline rebasing, missing or unexplained mutations, revoked readiness, proof reuse, and drift in either direction during the seal window. This remains a model contract; `address_space_build_prepare_activation` has not yet been changed to consume a kernel readiness proof. The source audit adds an important atomicity constraint: `paging_space_seal_for_activation` acquires and releases the shared mutation lock internally, while the full-commit path and aperture registry mutations also serialize through that lock. Readiness must therefore not be consumed in a separate unlocked check followed by the existing seal call, nor may activation preparation acquire the lock and call the current seal routine recursively. The kernel integration must pass the proof identity into the lock-owning seal boundary (or introduce a non-locking internal seal helper with a single lock-owning public wrapper), revalidate the token-keyed READY sidecar and allocator baseline-plus-mutation count under that lock, and mark the proof consumed/revoke construction authority in the same critical section that publishes `PAGING_SPACE_FLAG_SEALED`. The allocator generation captured for the activation report must be the same generation validated there and must still match after the seal returns. This prevents a proof-consumption/seal time-of-check-to-time-of-use gap while preserving the current IF=0 and non-reentrant lock contract. The current `address_space_build_prepare_activation` implementation has two additional integration points that must change together: its pre-seal boot-map check currently requires `BOOT_MAP_INSTALL_INFO.allocator_generation` to equal both the live allocator generation and `ADDRESS_SPACE_BUILD_INFO.sealed_generation`; the first equality must instead be checked against the Phase-B proof's baseline plus cumulative mutation count, while the second must remain intact to preserve the boot-map build-seal identity. Its post-seal check compares the live allocator generation to the pre-seal snapshot and must remain, with that snapshot being the proof-validated generation. The successful-idempotent branch must also require the report's final allocator generation to remain current and confirm that the token's construction authority is already revoked/consumed; it must never make a fresh or unconsumed proof appear consumed merely because the paging-space flags are sealed. Error paths before the atomic seal must leave a valid readiness proof retryable; once the seal and proof revocation commit together, no later report-population failure may restore construction authority.

The required integration must preserve two distinct generations: `BOOT_MAP_INSTALL_INFO.allocator_generation` remains equal to `ADDRESS_SPACE_BUILD_INFO.sealed_generation`, proving the original boot-map build snapshot, while the live allocator generation may advance only by the exact cumulative mutation count proven by the construction sidecar and Phase-B owner/journal/reachability evidence. Activation preparation must consume that completed proof, capture the resulting live generation, and require it to remain unchanged through `paging_space_seal_for_activation` and the final post-seal recheck. The activation report must record this final live generation, not rewrite the original build-sealed baseline. Any unexplained allocator mutation, missing/revoked proof, owner/journal mismatch, or generation change during the seal window must fail closed. This is the intended future contract; the current assembly still requires boot-map generation, live allocator generation, and build-sealed generation to be equal.


## Persistent journal transaction semantics

The full-commit callback cookie is updated before page-table link publication: each successful allocation appends its PA and increments the cumulative mutation counter. The full backend retains the callback release path for failure rollback. The reservation-scoped cookie must therefore be persistent across slot commits, but its retained-page inventory must describe only allocations still owned after successful publication. A failed commit must attempt to release only pages allocated by that commit, in strict reverse allocation order; each successful rollback release still increments the cumulative mutation counter. If every release succeeds, the pre-commit retained-page sequence is restored. The production backend continues attempting all remaining releases after an individual release failure; any page whose release fails remains owned and journaled as an unlinked leak, and the commit reports rollback failure. Such a journal entry is deliberately not treated as ready: Phase B must reject it because it is not reachable from the candidate aperture hierarchy. A partial allocation failure must likewise attempt to unwind all earlier allocations from that same attempt. Previously committed pages must remain in the journal and must never be popped by a later commit's rollback.

Added a host reference transaction model and tests for successful retention, rollback after failed publication, partial allocation failure, strict LIFO release, and counter saturation. The tests model callback semantics only; they do not execute the assembly callback/backend or establish that the current full-commit rollback path is correct at runtime.


## Token-keyed construction-sidecar binding model

The host reference model also checks Phase-B allocator-generation reconciliation: `current_generation` must equal the reservation baseline plus the cookie's cumulative `mutation_count`, with strict integer/range checks and overflow rejection. A failed mapping transaction that allocates and then releases pages leaves the retained journal unchanged but increments the mutation counter for both callbacks; the generation check therefore accounts for those mutations instead of inferring activity from retained-page count. The host reference model binds the exact `space_context` object by identity and rejects a substituted pointer. The 184-byte assembly sidecar now has storage for that identity at offset 176, but no kernel publisher or consumer populates or validates it yet. It requires the opaque row capability and root PA, root-set pointer/generation, build-context and build-info pointers, build sealed-generation snapshot, paging-space pointer/generation, manifest generation/fingerprint/hash/count, allocator pointer/generation, and dedicated journal pointer/capacity/count to match the supplied reservation/build snapshot. Pointer-like identities are compared by identity, not by value. It also requires the sidecar allocator baseline to equal the build-sealed generation, and requires the allocate/release callback function identities to match the sidecar while both callback cookie pointers resolve to the exact same cookie.

Negative reference cases cover token substitution, stale build generation, allocator-baseline mismatch, manifest mismatch, release-cookie mismatch, journal substitution, and revoked sidecar state. This is a host model of the intended capability predicate. No kernel path currently populates or enforces it; the sidecar remains zero-only and the existing full-commit path still does not perform this check.


The sidecar's `journal_count` is the last successfully published journal length, not necessarily the callback cookie's instantaneous `table_count`. During a commit, callbacks may append pages before PTE publication, so the sidecar validator permits `journal_count <= live table_count <= capacity`; it rejects a sidecar count greater than the live journal. After successful publication, the sidecar count advances to the retained-page count. If rollback fails, extra live journal entries remain visible but cannot satisfy Phase-B reachability/readiness validation. This pins the distinction between committed journal length, transient callback inventory, and cumulative mutation count.


The rollback reference model was tightened to mirror this production behavior: it attempts every release even after one fails, and a saturation test confirms that failed releases leave the still-owned pages in the journal rather than silently dropping them. This models fail-closed retention; it does not exercise the assembly rollback path.


A source-contract regression now pins the production rollback loop's continuation semantics: it decrements the transaction-local allocation count, calls the paired release callback with the release cookie, and continues the loop after recording a release failure. This protects the behavior the reference-model saturation case represents. It remains a source assertion, not an executed assembly rollback test.


## Production callback-cookie pairing gate

The full 4-KiB commit backend now enforces the minimum persistent-journal callback invariant for aperture commits before any allocator callback: the allocation cookie must be non-null and the release cookie must be the identical pointer. This check is conditional on the aperture reservation pointer in the edit context, so non-aperture full-commit callers retain their existing callback-cookie behavior. The paired function pointers and cookie still need to be captured in and revalidated against the construction sidecar; the new check is a necessary ABI guard, not the complete sidecar binding or build-authorized construction API.


The callback-cookie source-contract test now also asserts instruction ordering: the aperture-only non-null/equality guard must appear before `.full_allocate_loop` and before the exact-plan authorization call. This prevents a future refactor from moving the cookie-pair check past allocator side effects. The guard validates callback ABI consistency only; it does not authenticate the cookie against the token-keyed sidecar, which remains zero-only and unimplemented.


### Build-seal versus activation-seal regression boundary

The latest source-contract tests pin the sequencing distinction in the production sources: `address_space_build_seal` publishes the build-info sealed flag and original allocator-generation snapshot but does not seal the paging-space record; `address_space_build_prepare_activation` performs the later paging-space seal. The existing sealed-only aperture reserve and final commit authorizer must continue to require `PAGING_SPACE_FLAG_SEALED`. The tests also pin the current zero-only sidecar boundary, so a future partial implementation cannot accidentally treat the sidecar scaffold as build authority. These assertions protect the existing fail-closed behavior; they do not implement Phase A or Phase B.


### Sidecar reference-predicate structural validation

The host-side token-binding predicate now rejects malformed page inventories in addition to identity/generation mismatches: the root page must be page-aligned and have a non-wrapping 4-KiB extent; manifest pages and retained journal pages must be positive, aligned, in-range, and unique; the manifest must be nonempty; and generation/count fields must be positive bounded integers. Negative cases cover unaligned/out-of-range root and manifest pages, duplicate manifest entries, malformed and duplicate journal entries, and an out-of-range allocator generation. This tightens only the reference model; no kernel sidecar consumer exists yet.


### Final aperture authorization ordering regression

A source-contract test now pins the full commit backend's two distinct authorization points: exact manifest-slot authorization occurs before allocator callbacks, while live aperture authority is revalidated only after allocation/alias callbacks and final mapping-policy validation, and before the publication fence and first parent-link store. This protects the callback-sensitive final gate from being accidentally moved earlier or past the irreversible publication point. It is source-order regression coverage, not runtime execution evidence.


### Fail-closed handling of malformed sidecar model values

The host reference predicate now validates runtime types before applying arithmetic, modulo, comparisons, or collection operations. Malformed root/generation/count/capacity fields, a non-tuple manifest, a non-list retained-page inventory, and invalid page elements return `False` rather than raising an exception. This is important for keeping the model predicate a fail-closed validation boundary under malformed inputs. Regression cases exercise these malformed shapes; the change remains host-model-only and does not imply a kernel consumer.


### Table callback release-journal bounds hardening

The production `page_allocator_mapping_table_release` callback now validates the journal capacity as nonzero and no greater than `PAGE_ALLOCATOR_MAPPING_MAX_TABLES`, verifies `table_count` is nonzero and no greater than capacity, and checks the journal-array pointer is non-null and 8-byte aligned before indexing the LIFO tail. Previously the allocate callback enforced capacity bounds, but release only checked for a nonzero count and non-null pointer; a corrupted count/capacity or misaligned pointer could therefore reach an out-of-bounds or misaligned journal read. A source-contract test pins these checks before the tail-entry comparison. A second source-contract assertion pins the failure ordering: the callback must observe successful allocator release before it increments the mutation counter, decrements the retained-page count, or clears the journal entry. Thus a failed allocator release leaves the page represented in the persistent journal for later fail-closed readiness rejection. This is callback hardening only; it does not implement the construction sidecar lifecycle.


The allocate and release callbacks also reject a journal-array extent whose computed end address wraps 64-bit arithmetic. The capacity bound makes the byte-length multiplication bounded; the explicit carry check protects the base-plus-length calculation before any indexed journal access. Source-contract tests pin this overflow check ahead of the first array read in both callbacks.

Both table callbacks also validate the cookie's allocator identity pointer as non-null and 8-byte aligned before calling the allocator. This makes malformed callback state fail closed at the callback boundary rather than relying only on the allocator's deeper input validation.

The allocation callback's publication ordering is also pinned: allocator success is checked before the cumulative mutation counter advances, then the returned page is written into the journal before the retained-page count advances. An allocator failure therefore cannot create a journal entry or count a mutation that did not occur.

# M182 — post-handoff root-table resolver design
