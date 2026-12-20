# AP resource alias verification and initialization

## Scope and activation boundary

`ap_trampoline_resources_initialize` is the Rust-owned BSP post-mapping operation. Current startup invokes it for the first AP's resource set after mapping and before any AP launch operation. It accepts only a READY resource record whose mapping transaction is in the
LEDGERED state. The target address space must remain inactive, unsealed, and
not previously activated. The function does not modify that target root; it
uses a separately proven alias in the currently active BSP root to initialize
the already allocated AP stack and CPU-local physical extents.

The API is called from BSP kernel startup, not from AP startup. INIT/SIPI delivery,
AP admission, CR3 activation, TLB invalidation, and multicore execution remain
disabled during initialization. Both initializer orchestration and the BSP runtime smoke are Rust, in
`kernel/rust/src/cpu/ap_resources_initialize.rs` and
`kernel/rust/src/cpu/ap_resources_runtime_smoke.rs`. Guard
pages are not yet implemented.

## ABI and preconditions

The entry ABI is:

- `RDI`: `AP_TRAMPOLINE_RESOURCE_RECORD *`
- `RSI`: matching `AP_TRAMPOLINE_REQUEST *`
- `RDX`: completed 136-byte `AP_TRAMPOLINE_MAP_TRANSACTION *`
- `RCX`: `AP_TRAMPOLINE_RESOURCE_INIT_CONTEXT *`

`AP_TRAMPOLINE_RESOURCE_INIT_CONTEXT` is a separate 88-byte structure. It
references the output `PAGING_INFO` scratch record, current `CPU_INFO`, cache-
policy snapshot, 40-byte `PAGE_ACCESS_INFO`, table resolver and cookie, and two
caller-supplied candidate aliases: one for the AP stack extent and one for the
CPU-local extent. These aliases must already be addressable in the currently
active BSP root; the initializer does not derive them from the direct-map plan.
The context also includes the base and byte length of the complete BSP
call-stack region. That stack region must be aligned, non-wrapping, canonical
under the current 48- or 57-bit paging mode, sufficiently large for the current
frame and helper call frames, and disjoint from every candidate zeroing alias.

The caller must execute with interrupts disabled, own the global page-table
mutation lock as the BSP, and have no pending SMP reclamation barrier. Rust
rechecks the live interrupt flag, lock ownership and reclamation gate before
capturing the active-root snapshot or validating resource owners. The allocator
generation and AP owner records must remain stable throughout the operation.
The target paging root must differ from the captured active root.

## Input bundle

Rust validates the four primary control records as complete, aligned,
pairwise-disjoint extents and snapshots the context's active paging, CPU,
resolver/cookie, cache, page-access, stack alias, CPU-local alias, valid/reserved
flags and BSP call-stack bounds into its checked initializer frame. The
context is exactly 88 bytes.

## Resource-state preflight

Rust validates the AP resource record as READY with its exact valid
flags, clear errors/reserved fields and a nonzero launch generation. The
request and map transaction must carry that same generation. The map
transaction must be LEDGERED, name the same resource-record pointer, and have
no pending page, last error, rollback error or reserved data. State, generation
and malformed-identity failures retain distinct initializer status paths.

## Ready state and allocator preflight

Rust validates the AP resource record as READY with its exact valid
flags, clear errors/reserved fields and a nonzero launch generation. The
request and map transaction must carry that same generation. The map
transaction must be LEDGERED, name the same resource-record pointer, and have
no pending page, last error, rollback error or reserved data.

Rust also validates the allocator descriptor and generation before reading
its owner/free ledgers. The allocator must carry the valid flag, have a
nonzero generation no older than the resource record's claim epoch, and be
disjoint from the record, request, map transaction, initialization context,
scratch frame and declared BSP caller stack.

The input-bundle gate also proves that the full initializer frame, saved
registers and return address fit inside the declared caller stack, with the
extra page of downward-growing helper-call space reserved. Rust validates
both stack endpoints as canonical for the active 48- or 57-bit paging mode
and rejects a range that crosses canonical halves.

## Target paging-space validation

Rust validates the target `PAGING_SPACE_INFO`, `PAGING_SPACE_CONTEXT` and
`PAGING_INFO` records before consuming the target mapping ledger. The records
and mapping array must have complete aligned, non-wrapping extents that remain
disjoint from control records, metadata, the caller stack and scratch frame.
The target root must match both the launch request and target paging record,
remain distinct from the active root, and have no sealed, previously activated,
retiring or destroyed state. Resolver and cookie identity must agree with the
paging-space context. Rust invokes the existing paging-space pair and ledger
validators before resource initialization continues.

Rust validates active paging, CPU, cache-policy and page-access metadata
buffers against control records, the caller stack, target-space records and
all backing arrays, and checks the four metadata buffers pairwise. It also
proves that allocator free-range, owner and paging-space mapping arrays are
pairwise disjoint before any registry row is read or changed.

Rust validates both caller-supplied aliases as one pair before either
page walk. The intervals must be nonempty, non-wrapping, page-aligned and
mutually disjoint; each complete range must also avoid control metadata and
all backing arrays.

Rust performs the bounded existing-row scan and registry capacity admission
as one operation. A stale allocator generation is rebuilt against two fresh
rows; a current generation reuses only exact stack/local mappings found by the
scan. Capacity rejection happens before either new registry row is published.

## Alias proof and initialization order

Rust captures the active paging context again and validates its root and
CR3 identity against the original BSP snapshot. It also checks that the
address-space context still names the same active and target paging records,
resolver and cookie; the target root is not active, sealed, retiring or already
activated; the captured active root has a supported 48- or 57-bit width, NXE
and CR0.WP; and the cache snapshot and access registry describe that same
physical/virtual paging mode. Capture and snapshot mismatches retain distinct
alias, generation, state and invalid-input outcomes.

Rust validates that the allocator descriptor has its exact valid flag and a
nonzero generation no older than the resource-record claim epoch. The
allocator's storage must be disjoint from control records, scratch frame and
caller stack. It then verifies both physical resource extents against their
exact AP owner IDs before alias registration.

The two candidate aliases come directly from the caller. They may be existing
identity or other active-root mappings, but no particular alias form is
assumed. The initializer does not use `direct_map_plan_address`: that API
returns prospective addresses which are not dereferenceable until a separate
backend installs the map.

Rust validates the declared BSP call-stack interval and walks every 4-KiB
page of both caller-supplied aliases through the active root before either
registry entry is published. Every translation must resolve to the exact
corresponding physical page and have effective PRESENT and WRITABLE
permissions and supervisor access. NX is not required on this temporary alias
in the inherited active UEFI root: startup does not rewrite that root, and the
AP stack and CPU-local mappings in the inactive target root are independently
verified RW/NX. Rust also requires PAT index zero and calls the existing
`cache_policy_range_is_wb` validator to prove effective WB under the captured
MTRR/PAT policy, including live PAT and CR0 consistency checks. A supplied
alias that is not already mapped with those properties fails closed.

Both full extents pass the page-table and cache-policy checks before the access
registry is changed. Existing registry rows are scanned against both
candidates in virtual and physical address space. Only an exact same alias,
physical extent, page count, and owner tuple can be reused; any partial or
conflicting overlap fails before new registrations are published. The
registry's configured capacity is preflighted for both additions together.

Rust publishes both `PAGE_OWNER_AP_STACK` and
`PAGE_OWNER_AP_CPU_LOCAL` rows through `page_access_register_verified` only
after both complete alias extents have passed their checks. It then zeroes the
stack extent and CPU-local extent through `page_access_zero_owned`, recording
the independent CPU-local owner check in the startup diagnostics. Registry
publication preserves exact-idempotent rows and distinguishes capacity
failure from other registration failures. A zeroing failure stops the
sequence without reporting success. The stack allocation is page-granular;
the CPU-local object may span up to five backing pages when its requested
virtual start is not page-aligned.

Rust validates cache/access backing-array counts, capacities, aligned pointers
and non-wrapping extents before either array is dereferenced. Control records,
active and target paging metadata, allocator ledgers, paging-space ledger,
cache/access backing arrays, and the declared BSP call-stack interval are
checked for virtual-range overlap with the candidate aliases. The
context and metadata pointers are a trusted kernel-internal contract; their
backing storage must remain in kernel-owned frames, distinct from the AP-owned
resource extents. The initializer rejects malformed endpoints and stale
allocator generations rather than guessing or adopting existing mappings.

## Failure and recovery boundary

A failed active-root walk, PTE permission check, physical-address match, PAT
or MTRR proof, cache check, ownership check, or alias-disjointness check returns
without registering a new alias or changing resource contents. Both extents
are preflighted before the first registry publication. Exact-existing registry
rows are idempotent. A registry capacity or conflict error fails closed.

After both registrations, the zeroing routine revalidates the allocator
ownership and registered range before writing. This is a bounded synchronous
operation under the caller-held lock; it is not a page-fault recovery mechanism.
The Rust page-walk policy and caller-stack geometry are covered by kernel
unit tests using deterministic fixtures. The native build, relocation audit and
OVMF boot check are the acceptance tests for their linked ABI and execution
behavior.

## Validation

The focused reference/source-contract suite is
`tools/test_ap_trampoline_resource_initialize.py`; page-access registry
coverage remains in `tools/test_page_access.py`. These tests cover
caller-supplied aliases distinct from any prospective direct-map VA,
four-/five-level canonicality, exact page translation, permissions, PAT/MTRR
WB, protected ranges, registry conflict/capacity preflight, and no mutation on
a failed second extent. Rust unit tests exercise the orchestration through a
deterministic adapter; the Python suite models the contract and checks source
ownership and startup ordering. The audit also runs a conservative
local-label scope checker over direct branch targets in 40 kernel/boot assembly
sources (macro bodies are excluded); this caught
and corrected two pre-existing cross-function local-label branches. The extent
walker source contract explicitly checks that its loop bound loads the stored
page count rather than treating the frame offset as an immediate bound. Startup invokes the API for the first AP's mapped resource set but still does not enable AP execution.


## Startup integration after page-table allocation

Startup maps the AP stack and CPU-local extent into the
inactive kernel root before invoking the initializer. Those mappings can
allocate intermediate page tables and advance PAGE_ALLOCATOR_INFO.generation
after the resource allocator recorded its original generation.

The initializer now accepts a current allocator generation equal to or newer
than the resource record's allocation generation. It rejects a zero or
backward epoch, then continues to prove the exact AP stack and CPU-local owner
extents and requires the verified page-access registry to match the current
allocator epoch. The BSP holds the global mutation lock with interrupts
disabled throughout initialization. This preserves the original ownership
proof while allowing legitimate page-table allocations made after the AP
extents were claimed.

Startup supplies the physical identity aliases in the still-active UEFI
root, checks the initializer's result and the two new access-registry rows,
and reads back every qword in both extents to verify the zeroing side effect.
The target kernel root is still inactive; no AP entry binding, mailbox
preparation, SIPI delivery, or online admission occurs during initialization. Immediately
after the later CR3 handoff, startup invalidates this UEFI-root identity-alias
registry so no caller can reuse stale alias evidence under the kernel root.
