# M182 — post-handoff root-table resolver design

## Status

Design and safety boundary only. This document does not enable post-handoff
root mutation. Issue #41 remains open until the full-tree implementation and
OVMF/QEMU validation are complete.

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


## M182 complete-aperture verification

`paging_aperture_verify(root_set_info, space_info, space_context, token)`
is the only transition from `BUILDING` to `VERIFIED`. With interrupts disabled
and the shared mutation lock held, it revalidates the exact inactive root,
space generation, root-set pointer/generation, manifest identity, and full
manifest fingerprint. It then walks all 65,536 4-KiB virtual slots. Every
occupied hash slot must translate to its exact manifest PA with a 4-KiB leaf,
effective supervisor/read-only/NX permissions, and WB cache attributes; every
empty hash slot must remain not-present. The manifest fingerprint and root
identities are checked again after the walk. Any mismatch leaves the
reservation unverified and fails closed.

A `VERIFIED` reservation is terminal for further aperture mapping. This
verifier does not itself rebind the resolver or enable post-handoff mutation;
those remain separately gated.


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
