# AP resource mapping transaction

Milestone 81 introduces the mapping-publication contract for the physical
resources reserved by `ap_trampoline_resources_allocate`. The allocator still
owns physical stack and CPU-local extents; this layer is responsible for
publishing their mappings into one inactive target root and registering those
mappings in that root's lifecycle ledger.

## Required ordering

1. Require an allocated resource record, a valid inactive target root, IF=0,
   and BSP ownership of the global page-table mutation lock.
2. Map the complete stack extent, then the complete CPU-local physical extent.
   Every leaf must be supervisor, writable, NX, and effectively WB, with exact
   physical correspondence to the allocator-owned extents.
3. Treat an already-present mapping as unchanged only after a full walk proves
   exact physical address and permissions. Never overwrite a conflicting leaf.
4. If the second mapping fails, unmap only a first mapping newly committed by
   this transaction. Never remove a pre-existing exact mapping. If rollback
   fails, preserve the mapping and ownership facts in `ROLLBACK_REQUIRED`.
5. After both extents are committed or proven exactly unchanged, register each
   4-KiB extent in the address-space ledger. Record the number of successful
   registrations. A failure after page-table commit is not an ordinary failure:
   preserve the mappings and report `COMMITTED_UNLEDGERED` or
   `LEDGER_PARTIAL`; do not free physical pages or retry the transaction.
6. Only a fully ledgered record may proceed to initialization. Initialization
   must use separately verified active-root writable WB aliases; it must not
   infer that a target-root virtual pointer is writable in the BSP's current
   address space.

## State and recovery rules

The reference contract distinguishes `ALLOCATED`, `MAPPING_STACK`,
`MAPPING_LOCAL`, `MAPPINGS_COMMITTED`, `LEDGER_PARTIAL`,
`COMMITTED_UNLEDGERED`, `LEDGERED`, `ROLLBACK_REQUIRED`, and
`MAPPING_RECOVERY_REQUIRED`.

`COMMITTED_UNLEDGERED` and `LEDGER_PARTIAL` mean both complete mappings were
verified before ledger publication failed. Recovery retries only the missing
ledger operation; it never remaps or unmaps. A mapping callback's
`COMMITTED_UNLEDGERED` result is different: the PTE commit may have occurred,
but the adapter did not complete its post-commit proof. That record enters
`MAPPING_RECOVERY_REQUIRED`. Recovery must re-walk and verify the exact stack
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
stack plus 16-KiB CPU-local extent), one AP consumes 20 records; 12 such APs
require 240 free records, while 13 exceed the hard 256-record ceiling. Smaller
extents may permit more APs. The reference suite tests reduced configured
capacity and existing ledger occupancy. An alternative future improvement is
an atomic range-map/range-rollback API that can roll back safely before ledger
publication.

Recovery retries only the pending page's ledger registration; it never
replays a page commit or unmaps a committed-but-unledgered page. The API does
not provide one atomic operation spanning both resource extents. Initialization
remains blocked until every page of both extents is verified and ledgered.
## Validation boundary

`tools/test_ap_trampoline_resource_map.py` is a 56-test Python reference-state-machine
suite. It verifies ordering, rollback ownership, uncertain post-commit mapping
recovery, committed-but-unledgered ledger outcomes, ledger-only recovery, and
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

This milestone defines the callback ABI only. It does **not** add the NASM
`ap_trampoline_resources_map` loop, callback invocation, immediate ledger
registration, or runtime recovery entry points. Those remain the next adapter
implementation step; no mapping or AP startup is enabled by this contract.
