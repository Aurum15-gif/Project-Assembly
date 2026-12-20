# AP resource lifecycle coordinator and concrete dispatcher

## Live AP zero-access rejection

The BSP runtime smoke additionally proves that allocator ownership cannot be mistaken
for permission to access physical page contents. The routine receives the
kernel's PAGE_ACCESS_INFO record and full mapping-row storage, validates that
those buffers are disjoint from the allocator metadata, AP resource and
request records, and its own live call stack, then initializes the registry
at the allocator generation after both AP extents have been claimed.

With the mapping count still zero, it calls page_access_zero_owned on the
one-page AP stack using PAGE_OWNER_AP_STACK, then on the two-page
offset-rounded CPU-local extent using PAGE_OWNER_AP_CPU_LOCAL. Both calls
must return failure with PAGE_ACCESS_ERROR_NOT_MAPPED. The test also requires
the registry mapping count and allocator generation to remain unchanged and
verifies the owner ledger still contains the two exact extents. This proves
that a valid owner claim is insufficient to authorize a write: the trusted
page-table backend must first verify a complete active-root writable/WB alias
and register it.

The resources are then released in reverse acquisition order. The empty
page-access registry is reinitialized and checked against the post-release
allocator generation, so the smoke does not leave a stale registry epoch for
the remainder of startup. The regular startup page_access_init follows and
establishes its final empty registry state as before.

GitHub Actions run #619 (run ID 48904078421) passed on commit
99cfac6d1211669712c34adbd8941b9e1b3f8921. The source/ABI/boot regressions,
all five host-validation groups, native NASM assembly/link, and OVMF/QEMU boot
passed. The serial log contains both AP resource markers and both individual
zero-request rejection diagnostics before the page-access-ready and idle-loop
markers. NMI/vector-2, machine-check/vector-18, and double-fault/vector-8 via
IST1 tests passed, as did final CI outcome enforcement.

This validates only the fail-closed path of page_access_zero_owned for real
allocator-owned AP extents. It does not execute a successful zero, publish a
verified access mapping, install the direct map, map AP resources into an
inactive root, or run the complete ap_trampoline_resources_initialize path.
The APIC transport now delivers INIT assert/deassert to one enabled AP, but does not send
SIPI or execute the AP trampoline. AP startup/admission, AP-side execution,
CR3 activation, and physical-hardware validation remain disabled.

## Live AP resource reservation smoke

Startup now executes a bounded BSP-side smoke of
`ap_trampoline_resources_allocate` against the initialized physical-page
allocator. The routine takes the shared paging mutation lock with IF clear and
uses caller-owned BSS storage for one 96-byte resource record and one
128-byte request. It first supplies a deliberately noncanonical CPU-local VA
and requires `AP_TRAMPOLINE_RESOURCE_STATUS_INVALID` while the resource record
and allocator counters/generation remain unchanged.

The valid request uses a one-page (4-KiB) stack and a 4-KiB CPU-local object
whose VA begins at offset `0x123`. The allocator must therefore reserve two
physical pages for the CPU-local extent. The smoke checks the READY state,
the resource record's allocator generation, exact stack/local page counts,
dedicated `PAGE_OWNER_AP_STACK` and `PAGE_OWNER_AP_CPU_LOCAL` ledger rows,
and the allocator page-counter changes. It then releases CPU-local followed
by stack, as required by reverse acquisition order, and proves the original
free/owned page totals, generation delta, owner count, and free-range count
are restored. If a release fails, the smoke retries only the exact extent it
still tracks; any remaining ownership is kept in
`AP_TRAMPOLINE_RESOURCE_STATE_ROLLBACK_REQUIRED`.

The smoke runs after the general allocator test and before
`page_access_init` snapshots the allocator generation. It does not map or
initialize AP pages, inspect their contents, create an inactive root, prepare
a mailbox, send INIT/SIPI, activate CR3, or execute code on an AP. Only the
resource-allocation API is executed at runtime; mapping, binding, initialization,
and the lifecycle dispatcher remain source/reference tested only.

GitHub Actions run #605 (run ID 48903090439) passed on commit
`94e7715dbf6bf253157e1cc8a2af9007b3b70e87`. The full host validation groups,
native NASM assembly/link, normal OVMF/QEMU boot with the explicit AP-resource
smoke milestone, NMI/vector-2, machine-check/vector-18, and
double-fault/vector-8 through IST1 tests all passed; final outcome enforcement
passed. This verifies the BSP-side resource reservation API in QEMU only. The
AP mapping, binding, initialization, lifecycle dispatch, INIT/SIPI launch,
AP-side execution, and physical hardware remain untested and disconnected.



The Rust `ap_trampoline_resources_lifecycle_dispatch`
callback connects the journal to the existing allocation, mapping and
recovery, bind, initialization, root retirement, page unmap, bounded root
teardown and reverse-release APIs. It is installed by the exact callback
pointer in the lifecycle context. Its SysV64 return is an eightbyte pair:
EAX carries the lifecycle outcome and EDX carries the diagnostic status.

## Scope

The durable coordinator manages for the lifetime of one AP's
stack, CPU-local pages, guard reservation, and inactive address-space root.
The concrete `ap_trampoline_resources_lifecycle_dispatch`
adapter that connects the journal to the existing allocation, mapping and
recovery, bind, initialization, root retirement, page unmap, bounded root
teardown, and allocator-release routines. Neither milestone enables AP
startup or activates the target CR3.

The dispatcher uses an explicit 112-byte
`AP_TRAMPOLINE_RESOURCE_LIFECYCLE_ADAPTER` bundle rather than an implicit
global singleton. The lifecycle context's `cookie` must point to this exact
bundle and `step_callback` must name the concrete dispatcher. The bundle holds
the stable resource, request, mapping, address-space, validation, mapping
adapter, initializer, unmap, root-set, and 72-byte teardown-context pointers,
plus the caller-supplied authoritative AP launch-state validation callback and
cookie. All objects must remain resident and unchanged in identity for the
complete lifecycle.

The dispatcher entry is Rust-owned; no NASM dispatcher label remains.
It validates the lifecycle/context/adapter identity and IF state before
routing each durable phase to the corresponding Rust operation adapter.
The callback returns the outcome in EAX and the diagnostic in EDX using the
two-register SysV64 aggregate return convention. The BSP runtime smoke
is also Rust-owned; passing it is not evidence of full AP launch execution.

## Creation sequence

The lifecycle-step entry passes its journal and callback-context pointers
through the Rust extent/alignment/overflow gate before either record is read.
Malformed pointers return the existing INVALID status without a separate
assembly-only no-stack validation path.

The Rust coordinator validates the lifecycle/context entry, the referenced
resource/request/map/space identities, the map journal and reverse-unmap
cursor. It snapshots its durable journal before invoking the caller's SysV64
callback (RDI journal, RSI context, EDX operation, RCX page index, R8 cookie),
then verifies callback-context and journal immutability plus object identity.
EDX is captured as the optional callback diagnostic alongside the EAX outcome.
DONE/ALREADY advances only after phase-specific success postconditions pass;
RETRY and UNCERTAIN preserve the pending operation and generation; FATAL
marks the lifecycle failed.

ALLOCATE now uses a Rust dispatcher adapter as well. It takes the same global
IF=0 mutation lock, treats a READY record as ALREADY only when both exact
physical owner extents are still present, and otherwise calls the unchanged
allocator API for an EMPTY record. NO_SPACE remains retryable only on this
allocation path.

The Rust unmap adapter also owns the complete reverse-page transition:
it verifies the never-launched proof, derives the exact VA/PA/owner tuple,
rechecks the matching page-table and mapping-ledger state, calls the existing
single-page unmapper, rechecks the post-state and classifies detached-table
release failures. It returns the lifecycle callback outcome and diagnostic
without assembly-side PTE decisions.

The BIND and INITIALIZE dispatcher paths now share a Rust invocation
adapter. It acquires the global paging mutation lock with IF clear, calls the
existing low-level operation with its unchanged SysV64 arguments, releases the
lock, and packs the callback outcome and diagnostic for the lifecycle step.
Lock contention remains RETRY; a failed release is FATAL.

The coordinator advances one durable phase per call to
`ap_trampoline_resources_lifecycle_step`:

| Phase | Required operation | Completion condition |
|---|---|---|
| `ALLOCATE` | `ap_trampoline_resources_allocate` | Resource record is READY and exact stack/local page counts and physical bases are present. |
| `MAP` | `ap_trampoline_resources_map` or the matching map/ledger/rollback recovery entry point | Mapping journal is LEDGERED, both extent counters are complete, and no pending tuple remains. This mapper reserves the stack guard before its first PTE commit. |
| `BIND` | `ap_trampoline_resources_bind` | Full root, owner, permissions, cache-policy, and virtual-to-physical proof succeeds. |
| `INITIALIZE` | `ap_trampoline_resources_initialize` | Every active-root writable-WB alias is proved and both complete resource extents are zero-initialized. |
| `READY` | No callback | Terminal creation state; teardown may now be requested. |

After map completion and after root-retirement transitions, Rust revalidates
the target paging-space pair and complete mapping ledger before accepting
page-level evidence or inventory state.

The coordinator's preflight derives the stack page count from the configured
stack size and derives the CPU-local page count including its virtual start
offset. It validates 48-/57-bit canonical bounds, the request/root physical
identity, PCID-0 inactive/unsealed space, generation and record identity, and
pairwise non-overlap among the journal, callback context, resource record,
request, mapping journal, and paging-space record. The Rust preflight also
rejects null, misaligned and overflowing entry extents before reading any
caller-owned record. The callback context's disjointness from the four
referenced control records is checked in Rust before the transaction validator
checks the remaining record pairs.

The Rust dispatcher selects exactly one map action from the durable journal: EMPTY/PREPARED start mapping, an in-progress page phase uses mapping recovery, committed-but-unledgered or partially ledgered states use ledger recovery, ROLLBACK_REQUIRED invokes rollback, and LEDGERED triggers independent page verification. The Rust invocation adapter forwards the selected six-record argument bundle to the corresponding low-level mapping/recovery API; NASM no longer chooses among those callees. Unknown tags fail closed.

The Rust map executor owns this complete sequence: it selects exactly one
action from the durable journal, invokes the corresponding initial/recovery
mapper, classifies the resulting journal state, revalidates the target
paging-space pair and ledger, and verifies every stack/local PTE and mapping
row before returning ALREADY. Unknown journal states and failed verification
are fatal; UNCERTAIN and RETRY preserve their original diagnostic.

`MAP` may be retried while the mapping transaction is EMPTY, PREPARED, mapping,
recovery, committed-but-unledgered, partially ledgered, rollback-required, or
already fully LEDGERED. The callback chooses the corresponding existing
map/recovery API. A `ROLLBACK_REQUIRED` journal is admitted only when its
pending tuple is empty, mapped and ledgered counters agree for both extents,
and a nonzero rollback error records the prior failure. The dispatcher invokes
`ap_trampoline_resources_map_rollback_recover`; it removes only transaction-
owned ledgered pages in reverse order and releases the guard only after all
stack pages are absent. Successful rollback clears the error and returns the
journal to PREPARED, after which the coordinator returns RETRY and can safely
restart mapping on a later step. A guard-release-only rollback failure with no
remaining mapped rows is also admitted only when its recorded error is the
specific guard error. The coordinator will not advance to BIND until the
mapping transaction is fully LEDGERED. A partial map must never be treated as
success.

## Teardown sequence

`ap_trampoline_resources_lifecycle_begin_teardown` is accepted only from READY
with the full creation completion bitmap, a READY resource record, a fully
LEDGERED mapping transaction, and a context asserting `AP_QUIESCED`. That bit
is only a caller assertion. The `RETIRE_ROOT` callback must independently
consult the authoritative AP launch record and prove that the AP never started
using this target root. The root-set retirement API also requires the root to
remain inactive and never activated; this coordinator is not a live-AP hot-
remove implementation.

Teardown then advances in reverse acquisition order:

1. `RETIRE_ROOT` — Rust calls `paging_root_set_retire_inactive` after the
   launch manager confirms the AP never used the root. It reacquires the
   mutation lock, revalidates the paging-space pair/ledger and verifies the
   exact retiring-root descriptor before reporting DONE or ALREADY.
2. `UNMAP_CPU_LOCAL` — call the one-page unmap backend for each CPU-local page
   in descending page-index order.
3. `UNMAP_STACK` — unmap stack pages in descending page-index order.
4. `FINALIZE_ROOT` — Rust resumes the bounded
   `paging_space_teardown_step` executor and classifies COMPLETE, RETRY or
   fatal outcomes. It accepts DONE/ALREADY only after the space is exactly
   DESTROYED and the target root is absent from the sealed inventory. The
   executor's finalizer proves the mapping ledger and root entries empty,
   checks SMP reclamation quiescence, and removes the root-scoped guard.
5. `RELEASE_CPU_LOCAL` — return the complete CPU-local physical extent to the
   allocator.
6. `RELEASE_STACK` — return the stack extent last. The record is marked
   RELEASED only after both releases are confirmed.

The coordinator's page cursor is persistent and decrements only after a
successful/ALREADY callback outcome. Every unmap callback must return ALREADY
only when both the exact PTE and its matching mapping-ledger row are absent.
PTE/ledger disagreement is corruption and must not be repaired by guessing.

`FINALIZE_ROOT` can return RETRY while a root-owned mapping remains; its
callback may resume the root-drain plan on the next invocation. It can return
DONE/ALREADY only after the root-set finalizer has marked the space DESTROYED
and the mapping count is zero. Physical AP pages are never released before
that condition.

The allocator generation may advance after page-table installation, but it
must never regress below the generation recorded when the AP extents were
claimed. Rust owns both release operations: it verifies the exact DESTROYED
space and absent-root inventory under the mutation lock, derives checked
physical extents, requires the CPU-local extent to be free before releasing
the stack, classifies exact owner/free states, and invokes the allocator
release API. The stack path repeats the CPU-local-free proof while locked.

## Callback ABI and retry contract

`AP_TRAMPOLINE_RESOURCE_LIFECYCLE` is a fixed 128-byte journal. Its 24-byte
`AP_TRAMPOLINE_RESOURCE_LIFECYCLE_CONTEXT` contains the callback address, an
opaque cookie, and context flags. The callback is invoked with the System V
AMD64 ABI:

- `RDI`: lifecycle journal
- `RSI`: lifecycle context
- `EDX`: current operation/state
- `RCX`: page index (zero for non-page operations)
- `R8`: opaque cookie
- `EAX`: callback outcome; `EDX` returns an optional implementation error

Rust verifies that interrupts remain disabled before routing into the callback. The dispatcher’s lock-acquisition helper repeats the IF check before taking the shared mutation lock. The callback must not modify the coordinator journal or callback context. It
may modify only the operation-specific resource, map, paging-space, guard, and
allocator state. The coordinator snapshots and verifies its persistent fields
around every callback.

| Outcome | Meaning | Coordinator behavior |
|---|---|---|
| DONE | Operation completed and exact postcondition independently verified. | Advance phase/cursor and generation. |
| ALREADY | Exact postcondition already exists; no duplicate side effect needed. | Advance phase/cursor and generation. |
| RETRY | No ambiguous side effect; retry is safe. | Preserve operation, index, and generation. |
| UNCERTAIN | A side effect may have committed but its outcome is not yet known. | Preserve operation, index, and generation; callback must reconcile before retry. |
| FATAL | Corruption, ownership conflict, or unrecoverable contract violation. | Mark the lifecycle FAILED; no automatic reclamation follows. |

ALREADY is proof-based. For allocation it requires exact owner extents; for
mapping it requires the exact mapped and ledgered page set; for unmapping it
requires both PTE and ledger absence; for root finalization it requires the
DESTROYED root state; and for physical release it requires the entire extent
free with no owner overlap. The page allocator release operation itself is
not assumed to be idempotent: the adapter must inspect the complete owner and
free-range ledgers before deciding between ALREADY and a new release call.

The `AP_QUIESCED` flag is rechecked on every teardown step, but it is not a
hardware observation. The built-in dispatcher calls the adapter's
`launch_state_validate` function on every teardown operation with the target
APIC ID, launch generation, root physical address, and caller cookie. The
callback must return exactly one only when the AP is authoritatively proven
never to have used this root. The root-set retirement/finalization routines
remain independent page-table and SMP-reclamation gates. This is not a live-AP
hot-remove implementation.

## ABI, dispatcher, and integration boundary

The lifecycle journal is 128 bytes and its callback context is 24 bytes. The
concrete adapter bundle is 112 bytes and points at the existing 72-byte
`PAGING_SPACE_TEARDOWN_CONTEXT`, which in turn owns the page-unmap and
root-finalizer contexts. The 96-byte resource record, 128-byte AP
request/validation structures, 136-byte mapping transaction, 40-byte mapping
adapter, and 56-/64-byte guard request/registry row remain unchanged. The new
`AP_TRAMPOLINE_RESOURCE_STATE_RELEASED` value is additive.

`ap_trampoline_resources_lifecycle_dispatch` is the built-in implementation
for the lifecycle callback ABI. It validates the exact callback cookie and
function address, all referenced object identities, adapter/control-block
disjointness, launch and APIC generation identity, BSP topology snapshot,
map transaction state, and nested teardown/finalizer context binding. It
routes EMPTY/PREPARED, mapping recovery, ledger recovery, and rollback-required
journal states to the matching existing APIs. A journal already marked
LEDGERED is accepted only after every AP stack and CPU-local page is
independently proven by both an exact one-page mapping-ledger row and the
external `verify_page` callback.

During teardown the dispatcher revalidates the caller-supplied AP launch
proof. Rust derives each exact stack/CPU-local page virtual/physical/owner tuple
from the reverse-unmap cursor using checked page-count, index and address
arithmetic. The dispatcher then confirms exact PTE/ledger agreement before
each unmap, runs the bounded
root teardown controller, verifies the target root is DESTROYED and absent
from the root inventory, and only then releases CPU-local pages followed by
stack pages. Rust derives the complete release base, page count and checked exclusive end
from the resource record before ledger classification or release. The stack
release path checks that the CPU-local extent is free before lock acquisition
and rechecks it under the allocator mutation lock immediately before reclaiming
the stack. Release retries are reconciled against the full owner and free
ledgers; a partial or conflicting allocator state is fatal. The
caller-supplied `launch_state_validate` remains a trust boundary: this code
cannot independently infer whether an AP executed on a root.

The dispatcher can drain ledger-backed 4-KiB mappings. It does not split huge
mappings or remove untracked residual leaves; those make root finalization
fail closed and prevent AP physical-page reclamation. Caller-owned root-set,
space, teardown, allocator, request, journal, and callback metadata must stay
resident until completion. A FAILED lifecycle intentionally retains any pages
whose safe release has not been proven.

The lifecycle coordinator, concrete dispatcher, binding, root retirement,
teardown, and AP-side paths remain reference/source-contract implementations
and are not invoked by startup. Startup retains the physical AP resources;
Startup also invokes the pagewise mapper and zero-initializer described
below. The full lifecycle coordinator and teardown remain opt-in. Physical
hardware validation is still outstanding. SIPI delivery, CR3 activation for an
AP, TLB invalidation for AP execution, AP-side execution, and multicore
admission remain disabled. The INIT-only transport leaves the target AP
waiting for SIPI.


## Startup-retained AP extents

Startup extends the earlier allocation/release smoke with one persistent startup
reservation. When MADT reports an enabled non-BSP processor, the BSP selects the
first such AP and calls ap_trampoline_resources_allocate under the global
mutation lock. It retains a four-page stack and one page backing a 128-byte
CPU-local object, tagged with the dedicated AP owner IDs. The resource record
remains READY; the two physical extents are not released after the startup
check.

The reservation runs before page_access_init, so the verified access
registry captures the post-allocation generation. Startup independently checks
the allocator generation and exact owner rows, then reports the selected APIC
ID. No resource page is mapped, read, written, or zeroed. Mailbox preparation,
SIPI delivery, AP entry execution, and online admission remain disabled.
## Startup maps the first AP's resources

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

The temporary UEFI identity-alias access registry used during startup is invalidated at the subsequent CR3 handoff. The target-root mapping ledger and the AP physical owner claims remain intact; later cleanup must establish aliases in the then-active root before touching the extents.

## AP-local worker stack extension

The first AP's retained stack extent expands from four to six pages. The
top four pages keep the existing RSP0 and three IST stack slices unchanged;
the two lower pages are dedicated to the AP's worker-thread stacks. The
CPU-local scheduler record grows from 256 to 320 bytes and remains within its
single mapped/owned page. Resource allocation, inactive-root mapping,
independent page verification, lifecycle-ledger publication, and active-root
zeroing continue to use the complete recorded extents rather than fixed page
counts. The AP timer dispatcher keeps both thread frames and the pending
switch-frame pointer in that CPU-local record.


## Per-AP startup resource reservation

The owner-ledger reservation transaction now covers across every
enabled non-BSP processor in the validated MADT inventory. The BSP allocates
a separate six-page scheduler stack and one page-rounded CPU-local extent for
each AP, then retains the matching resource record and launch request in a
slot indexed by the MADT candidate order. Each allocation is independently
checked against the allocator generation and its exact stack/CPU-local owner
rows. The complete reservation batch is finished before page-access registry
initialization snapshots the allocator generation.

The QEMU boot test uses four virtual CPUs and requires three distinct AP
resource reservations. This milestone reserves ownership only for the full AP
set; the existing map/launch/admission path still operates on the first AP.
Later work maps and launches each retained slot and verifies that every AP is
online and running its own preemptive threads.
