# AP resource mapping transaction

Milestone 81 introduces the mapping-publication contract for the physical
resources reserved by `ap_trampoline_resources_allocate`. The allocator still
owns physical stack and CPU-local extents; this layer is responsible for
publishing their mappings into one inactive target root and registering those
mappings in that root's lifecycle ledger.

## Required ordering

1. Allocate the AP resource record first. Keep it `READY` and unbound while the
   mapping adapter runs. The adapter requires IF=0 and a valid inactive,
   unsealed target root; its individual paging backends acquire and release the
   shared mutation lock around each change.
2. Call `ap_trampoline_resources_map` with an empty 136-byte transaction
   journal and a valid 40-byte `AP_TRAMPOLINE_MAP_ADAPTER_CONTEXT`. The
   `map_page` callback may commit only one absent 4-KiB leaf in the target
   root, with supervisor, writable, NX, effectively-WB semantics, through the
   controlled paging planner/commit backend. It must not update the lifecycle
   ledger itself.
3. After each callback reports `COMMITTED`, the mapper calls `verify_page`
   independently with the same target root, VA, PA, flags, and cookie. Only an
   exact-present result permits the mapper to publish a one-page
   `paging_space_register_verified` row using the matching AP stack or
   CPU-local owner tag. The next page is not attempted until this publication
   succeeds. An absent or conflicting verification result is retained as
   `MAPPING_RECOVERY`; it is not accepted as proof of a completed commit.
4. Existing destination translations are conflicts, including exact matches;
   they are never adopted because the ledger has no borrowed-mapping ownership
   bit. A definite map failure or conflict rolls back only transaction-owned,
   already-ledgered pages, in reverse page order. An unsuccessful rollback
   leaves `ROLLBACK_REQUIRED`.
5. A ledger insertion failure leaves the current committed page pending as
   `COMMITTED_UNLEDGERED` or `LEDGER_PARTIAL`. The mapper must not unmap that
   page or replay its page-table commit. An uncertain map callback result, or
   failure of independent post-commit verification, leaves the exact pending
   VA/PA/kind tuple in `MAPPING_RECOVERY`.
6. After the mapper returns success, call `ap_trampoline_resources_bind` under
   the BSP mutation lock with interrupts disabled. Bind revalidates allocator
   ownership and the complete root/permission/cache policy. Initialization is
   a later phase and additionally requires a separately verified active-root,
   supervisor-writable, effective-WB alias for both complete extents. The
   mapper does not provide alias resolution or zero-initialization; guard-page
   reservations are added in Milestone 88.

The mapper itself does not require the caller to hold the shared mutation lock;
its paging callbacks and ledger/unmap backends own their bounded lock operations.
Do not call the mapper while externally holding that non-reentrant lock. The
subsequent resource binder has the distinct owner-held-lock precondition above.

## State and recovery rules

Milestone 86 adds three runtime recovery entry points. Each takes the same six
arguments as `ap_trampoline_resources_map` and enters its complete validation
path: the journal identity/generation, target-root pair, unsealed state,
ledger integrity, control-storage disjointness, extent bounds, and configured
capacity are rechecked before a callback or unmap operation is attempted.

- `ap_trampoline_resources_map_recover` accepts only `MAPPING_RECOVERY`. It
  independently verifies the pending VA/PA. An exact-present result proceeds
  directly to ledger publication. An exact-absent result permits one map
  callback retry, followed by a second exact verification. Conflict or
  uncertainty preserves the pending journal. A definite retry failure after
  verified absence clears the pending page and rolls back earlier owned,
  ledgered pages.
- `ap_trampoline_resources_ledger_recover` accepts only
  `COMMITTED_UNLEDGERED` or `LEDGER_PARTIAL`. It verifies the exact pending
  translation and retries exactly one ledger insertion. It never calls the map
  callback for that pending page. After success, the normal stack-then-local
  loop resumes from the durable mapped counters; already completed pages are
  not replayed.
- `ap_trampoline_resources_map_rollback_recover` accepts only
  `ROLLBACK_REQUIRED`, requires no pending page and equal mapped/ledgered
  counters, and retries removal through `paging_space_unmap_page` in reverse
  order (CPU-local pages before stack pages). A clean rollback returns the
  journal to `PREPARED`; another failure keeps `ROLLBACK_REQUIRED` and the
  remaining counters.

The ordinary `ap_trampoline_resources_map` entry accepts only a zeroed journal
or `PREPARED` after a clean rollback. It does not implicitly recover other
states. A caller must select the recovery entry point matching the durable
state; a mismatched or malformed state is rejected. Do not bind, initialize,
launch, or free the resource set until recovery returns success and the mapper
has reached `LEDGERED`.

The Python reference contract models `ALLOCATED`, `MAPPING_STACK`,
`MAPPING_LOCAL`, `MAPPINGS_COMMITTED`, `LEDGER_PARTIAL`,
`COMMITTED_UNLEDGERED`, `LEDGERED`, `ROLLBACK_REQUIRED`, and
`MAPPING_RECOVERY`. The runtime journal uses the fixed state constants in
`kernel/rust/src/cpu/ap_records.rs`. The separate map and ledger recovery modes are
intentional: an uncertain PTE commit must first be independently reconciled,
whereas a committed-but-unledgered page must never be remapped.

For AP-owned resource extents, every destination VA slot must be absent before
commit. The existing ledger and unmap ABI has no borrowed-mapping ownership
flag, so an exact-existing destination is a conflict and is never adopted.
The per-page ledger layout consumes one record per resource page. The hard
ceiling is 256 records (`PAGING_SPACE_MAX_MAPPINGS`); initialized capacity may
be lower. A 64-KiB stack plus an unaligned 16-KiB CPU-local object can consume
21 records per AP; twelve such AP pairs require 252 free records and thirteen
exceed the ceiling.

Initialization remains blocked until every page in both extents is verified
and ledgered. Milestone 87 adds the separate, opt-in
`ap_trampoline_resources_initialize` operation. It verifies a writable,
supervisor-only, NX, effectively-WB alias for every page through the current
active root, registers the exact aliases, and zeroes both complete resource
extents. Its ABI, preconditions, verification order, and activation boundary
are documented in `docs/AP_RESOURCE_INITIALIZATION.md`. M192 connects the
mapper and initializer to BSP startup for the first enabled non-BSP processor;
the target root remains inactive and no AP entry is launched. Milestone 88
adds a root-scoped, unmapped guard page below each AP stack; see
`docs/AP_STACK_GUARD.md`.

## Mapping adapter callback ABI

The BSP adapter in `kernel/rust/src/cpu/ap_startup_pages.rs` requires the
current AP resource record as the cookie and the inactive kernel root as
the target. It obtains the request, edit and commit contexts, plan scratch,
allocator, resolver and cache policy directly from the fixed startup records.
The map callback accepts an aligned page only at its matching physical
offset in a READY stack or CPU-local allocation. Only a valid one-page plan,
with or without missing tables, can reach the full commit backend. The
verifier does a fresh walk and checks the 4 KiB leaf, supervisor write and
NX permissions, PAT index zero and effective write-back policy.

`AP_TRAMPOLINE_MAP_ADAPTER_CONTEXT` is a separate fixed 40-byte callback
contract. Its `map_page` callback receives the target `PAGING_INFO`, one VA,
one PA, the required map flags, and a caller cookie. It must only attempt an
absent 4-KiB slot in the inactive target root and must use the controlled
planner/commit backend; it must not publish the lifecycle ledger itself. The
adapter is responsible for immediate one-page registration after a definite
commit. The `verify_page` callback independently distinguishes exact-present,
absent, and conflicting translations for uncertain post-store recovery. The
context also carries the existing `PAGING_SPACE_UNMAP_CONTEXT` used for
transaction-owned rollback.

The map callback result explicitly distinguishes definite commit, uncertain
post-commit outcome, ordinary failure, and pre-existing translation. The last
result is not adoptable for AP-owned resources because the lifecycle ledger
cannot encode borrowed ownership. Verification likewise distinguishes exact
presence, absence, and conflict. These result codes prevent a callback's
uncertain PTE store from being confused with a failed map or a ledger-only
retry.

## Milestone 85 — NASM mapping transaction adapter

Added the exported `ap_trampoline_resources_map` entry point and its internal
one-page ledger publisher. The entry point binds the supplied request root to
the target paging-info and address-space metadata, validates the inactive
unsealed root and existing ledger, rejects aliased control storage, and
preflights the configured ledger capacity plus current occupancy before any
mapping callback runs. It rechecks stack/local virtual and physical extents,
canonicality, physical-address width, non-overlap, request/resource generation,
and journal identity. Mapping callbacks run stack first and CPU-local second;
a definite 4-KiB commit is independently checked by `verify_page` and only
then followed by a one-page `paging_space_register_verified` call before the
next page commit. The mapper is called after allocation and before the final
`ap_trampoline_resources_bind` proof.

A pre-existing destination is a conflict and is never adopted. Definite map
failure or conflict triggers reverse-order rollback of transaction-owned
ledgered pages through `paging_space_unmap_page` (CPU-local pages before stack
pages). A failed rollback leaves `ROLLBACK_REQUIRED`. An uncertain commit
preserves the exact pending VA/PA/kind in `MAPPING_RECOVERY`; a ledger failure
preserves `COMMITTED_UNLEDGERED` or `LEDGER_PARTIAL`.

## Milestone 86 — runtime AP mapping recovery entry points

Added `ap_trampoline_resources_map_recover`,
`ap_trampoline_resources_ledger_recover`, and
`ap_trampoline_resources_map_rollback_recover`. All three share the mapper's
full root, request, ledger, capacity, generation, and alias preflight rather
than bypassing it with separate weak recovery paths.

Mapping recovery verifies the exact pending translation first. It retries the
map callback only when verification proves the destination absent, then
verifies a definite commit again before one-page ledger publication. A definite
retry failure after verified absence safely rolls back prior owned pages;
conflicts and uncertain outcomes keep the pending state. Ledger recovery verifies
and retries only the missing ledger insertion and never remaps that page. Both
paths resume the ordinary stack-then-local loop from durable progress counters.
Rollback recovery requires a cleared pending tuple and mapped/ledgered counter
equality, then retries the existing reverse-order unmap helper.

The three APIs preserve the 136-byte mapping journal and 40-byte callback
context ABIs. The focused AP resource-map suite now has 94 passing tests,
including regression checks for capacity-limit preservation during recovery
and exact stack-frame restoration. These remain Python reference/source-contract checks, not execution of NASM
machine code. This M88 validation note predates M191/M192 native integration:
M192 now maps and initializes the first AP's resources in the inactive kernel
root, while SIPI launch and AP CR3 activation remain disabled.

## Milestone 88 — AP stack guard-page reservation

The mapper now reserves the single 4-KiB virtual page immediately below the
AP stack before the first map callback. `PAGING_GUARD_RESERVATION` binds that
page to the target root, complete stack extent, APIC ID, owner tag, launch
generation, and 48-/57-bit canonical width. The reservation is virtual only;
it does not consume a physical allocator page.

The generic planner rejects 4-KiB and 2-MiB mappings overlapping the reserved
page. `paging_space_register_verified` independently rejects ledger rows that
would overlap it, including rows published by custom mapping callbacks. The
reservation remains active through a successful mapping and all recovery
states. Reverse-order rollback removes all stack PTEs and ledger rows before
releasing the guard. A failed guard release is retained as a retryable
`ROLLBACK_REQUIRED` condition, including the zero-remaining-mappings case.

Final root retirement removes that root's guard rows only after the mapping
ledger and all root entries are empty and the SMP quiescence proof succeeds.
The root is already permanently RETIRING and non-mappable at that point.
Detailed policy, ABI, and validation coverage are in
`docs/AP_STACK_GUARD.md`.


## Milestone 192 — startup maps the first AP's resources

BSP startup now invokes ap_trampoline_resources_map after the private kernel
root has been built but before it is sealed. The first enabled non-BSP MADT
processor's four-page stack is mapped at 0xFFFFC00000001000. Startup selects
the CPU-local backing page from a bounded 1-MiB high-half window by checking
the target PTE, guard registry, and lifecycle ledger; the 128-byte object
retains its 0x123 offset. The immediately preceding stack page is reserved as
the AP stack guard.

The startup adapter classifies each callback page against the exact physical
resource record and virtual request. It uses paging_plan_map_4k and
paging_commit_map_full for one absent page at a time. A separate verifier
walks the target root after every commit and requires an exact 4-KiB physical
match, supervisor RW/NX permissions, PAT index zero, and effective WB cache
policy. Only then does the mapper publish the one-page owner-tagged lifecycle
row. The mapper itself requires a complete LEDGERED transaction, matching
mapped/ledgered counters, no pending tuple, and exact one-page owner rows.

Page-table allocation can advance the allocator epoch after the AP data pages
were claimed. Resource initialization therefore treats the resource record's
allocator generation as a lower bound, then revalidates both exact owner
extents and requires the page-access registry to match the current allocator
generation. This is not permission to adopt stale ownership.

The startup refreshes the verified access registry after mapping, then calls
ap_trampoline_resources_initialize under the BSP mutation lock. The
initializer independently verifies writable supervisor NX effective-WB
aliases in the still-active UEFI root, registers both aliases, and zeros the
complete extents. Startup reports success only after the initializer returns
its verified success status.

The mapping and initialization occur while the target kernel root remains
inactive and unsealed. The mapped APIC ID must match the resource reservation
and the later bounded INIT target. No trampoline mailbox is prepared, no SIPI
is sent, and the AP remains offline. The concrete AP entry and resource bind
are deferred until the next milestone supplies the AP entry contract.

The page-access rows used for zeroing are UEFI-root identity aliases. Startup clears the registry validity, row count, and allocator epoch immediately after the later CR3 handoff; the AP's dedicated virtual mappings in the kernel root remain intact.
