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
   mapper does not provide alias resolution, zero-initialization, or guard
   pages.

The mapper itself does not require the caller to hold the shared mutation lock;
its paging callbacks and ledger/unmap backends own their bounded lock operations.
Do not call the mapper while externally holding that non-reentrant lock. The
subsequent resource binder has the distinct owner-held-lock precondition above.

## State and recovery rules

The following recovery semantics are covered by the Python reference model.
Milestone 85 implements the mapping states and preserves pending evidence, but
it does not yet export runtime recovery entry points for uncertain mapping,
ledger-only retry, or failed rollback. Treat every non-success mapping status
as a hard stop: do not bind, initialize, launch, or free the resource set until
separate reconciliation has been implemented and completed.

The Python reference contract models `ALLOCATED`, `MAPPING_STACK`,
`MAPPING_LOCAL`, `MAPPINGS_COMMITTED`, `LEDGER_PARTIAL`,
`COMMITTED_UNLEDGERED`, `LEDGERED`, `ROLLBACK_REQUIRED`, and
`MAPPING_RECOVERY`. The runtime journal uses the fixed state constants in
`include/ap_trampoline.inc`.

`COMMITTED_UNLEDGERED` and `LEDGER_PARTIAL` mean both complete mappings were
verified before ledger publication failed. Recovery retries only the missing
ledger operation; it never remaps or unmaps. A mapping callback's
`COMMITTED_UNLEDGERED` result is different: the PTE commit may have occurred,
but the adapter did not complete its post-commit proof. That record enters
`MAPPING_RECOVERY`. Recovery must re-walk and verify the exact stack
mapping, finish or verify the local mapping, and only then begin ledger
publication. It must not treat an uncertain mapping commit as a ledger-only
retry. Failed verification leaves the record in mapping recovery with physical
ownership retained. `ROLLBACK_REQUIRED` remains a separate state for failed
removal of a transaction-owned mapping; blindly rerunning publication is
forbidden.

The existing `paging_space_register_verified` API can register a contiguous range
in one record, but `paging_space_unmap_page` requires that ledger record before
it can remove a PTE. The current APIs therefore cannot safely roll back a
partially mapped, not-yet-ledgered extent. The adapter design must register
one page immediately after each successful page commit, before advancing to
the next page. This makes each completed page independently removable if a
later page fails. A ledger insertion failure stops the operation with exactly
one committed-but-unledgered page recorded for ledger-only recovery.

For AP-owned resource extents, the adapter must require every destination VA
slot to be absent before commit. Although the generic reference model tracks
`EXACT_UNCHANGED` mappings without claiming ownership, the existing ledger and
unmap ABI has no borrowed-mapping flag: adopting a pre-existing translation
would let later teardown remove a mapping the AP transaction did not create.
Therefore an exact-existing destination is a conflict for this specific
adapter, and any earlier pages created by the transaction must be rolled back
through their already-published per-page ledger entries. This per-page ledger
layout consumes one ledger slot per resource page. The ledger has a hard
256-record ceiling (`PAGING_SPACE_MAX_MAPPINGS`), while `paging_space_init`
accepts a caller-selected capacity from 1 through 256. Admission must validate
the initialized capacity and current `mapping_count`, then sum actual page
counts for every AP resource and compare them with the remaining slots before
the first page-table mutation. At maximum configured resource sizes (64-KiB
stack plus a 16-KiB CPU-local object), one AP consumes 20 records when the
CPU-local start is page-aligned and up to 21 when it crosses a page boundary;
12 worst-case APs require 252 free records, while 13 exceed the hard 256-record
ceiling. Smaller
extents may permit more APs. The reference suite tests reduced configured
capacity and existing ledger occupancy. An alternative future improvement is
an atomic range-map/range-rollback API that can roll back safely before ledger
publication.

Recovery retries only the pending page's ledger registration; it never
replays a page commit or unmaps a committed-but-unledgered page. The API does
not provide one atomic operation spanning both resource extents. Initialization
remains blocked until every page of both extents is verified and ledgered.
## Validation boundary

`tools/test_ap_trampoline_resource_map.py` is an 86-test Python reference and
source-contract suite. It verifies ordering, rollback ownership, uncertain
post-commit mapping recovery, committed-but-unledgered ledger outcomes,
ledger-only recovery, and
the verified writable-WB initialization gate. It does not execute NASM or prove
page-table machine-code behavior. Native assembly/link and QEMU/OVMF boot remain blocked by the missing
NASM and emulator/firmware toolchain.

## Persistent transaction journal (Milestone 82 foundation)

`AP_TRAMPOLINE_MAP_TRANSACTION` is a separate, fixed 136-byte caller-owned
journal. It does not change the 96-byte allocation record or the 128-byte
request/validation ABIs. It binds the journal to the resource record, target
space, target context, and launch generation; stores the derived stack and
CPU-local virtual bases and expected page counts; and keeps mapped-page and
ledgered-page progress separately for both extents. A pending page records
both its VA and PA plus whether it belongs to the stack or CPU-local extent.

The journal states distinguish prepared, per-extent mapping, uncertain
post-commit mapping, committed-but-unledgered, partially ledgered, fully
ledgered, and rollback-required outcomes. In particular, an uncertain page
commit cannot be mistaken for a normal ledger retry. The transaction record
is only an ABI and persistent-state foundation in this milestone: the NASM
mapping adapter, page-table commit callback integration, recovery entry point,
and runtime initialization remain unimplemented. No caller may infer that
adding this journal makes AP mappings executable or startup-safe.


## Milestone 83 — transaction orchestration reference model

The AP resource-map reference suite now includes a transaction-level journal
orchestrator in addition to the prior per-extent state-machine helpers. Its
preflight binds nonzero resource/space/context identities and a launch
generation, validates canonical virtual extents and page-aligned physical
ranges, rejects stack/CPU-local virtual overlap, and checks the configured
ledger capacity and current occupancy before any mapping callback is invoked.

The orchestration model maps stack pages followed by CPU-local pages and
registers each committed page immediately before advancing. It rejects
pre-existing translations for AP-owned destinations, rolls back only
transaction-owned ledgered pages in reverse order, and preserves a
rollback-required state on failed removal. A post-commit uncertain result
requires an independent exact mapping verification before ledger insertion;
a ledger-only failure retries only the pending ledger operation. Resumption
skips pages already mapped and ledgered, rather than replaying their commits.

This is still a Python reference model, not the runtime adapter. No NASM
`ap_trampoline_resources_map` or recovery entry point was added in this
milestone. The model's checks do not prove the runtime page-table callback
ABI, effective cache type, active-root writable alias, or actual zeroing.

## Mapping adapter callback ABI (Milestone 84 foundation)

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
preserves `COMMITTED_UNLEDGERED` or `LEDGER_PARTIAL`. These last two outcomes
are deliberately not replayed by the mapping entry point. Runtime mapping
recovery, ledger-only recovery, rollback recovery, active-root writable-WB
alias resolution, and actual resource zeroing remain separate follow-on work.

The focused AP resource-map suite now includes runtime source-contract checks
for pagewise callback/verification/ledger ordering, capacity admission, root
binding, non-aliasing, pending-state preservation, and reverse-order rollback. Native
NASM assembly/link is still unverified because NASM is unavailable; QEMU and
OVMF are also unavailable. The reference and source-contract tests do not
execute the machine code. AP startup, INIT/SIPI delivery, CR3 activation, TLB
invalidation, and multicore execution remain disabled.
