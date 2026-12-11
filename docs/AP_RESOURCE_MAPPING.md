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

The existing `paging_space_register_verified` API accepts a contiguous range
(`PAGING_SPACE_MAP_REQUEST.page_count`) and inserts one ledger record only
after it has walked and verified every 4-KiB translation in that range. Thus
stack registration and CPU-local registration are two independent atomic
ledger operations, not one operation per page. Partial ledger publication can
occur between those two extents: the stack record may be present while the
CPU-local record is absent. Recovery must inspect the recorded extent count
and retry only the missing range registration. The API does not provide one
atomic operation spanning both extents. This milestone does not yet provide a
resource teardown API, stack guard pages, or startup wiring.

## Validation boundary

`tools/test_ap_trampoline_resource_map.py` is a 41-test Python reference-state-machine
suite. It verifies ordering, rollback ownership, uncertain post-commit mapping
recovery, committed-but-unledgered ledger outcomes, ledger-only recovery, and
the verified writable-WB initialization gate. It does not execute NASM or prove
page-table machine-code behavior. Native assembly/link and QEMU/OVMF boot remain blocked by the missing
NASM and emulator/firmware toolchain.
