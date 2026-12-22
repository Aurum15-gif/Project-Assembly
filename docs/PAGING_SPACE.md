# Address-space mapping lifecycle ledger

## Scope

The paging-space lifecycle is implemented in Rust under
`kernel/rust/src/mm/space_checks.rs`, `space_ledger.rs`, and `space_ops.rs`,
with root inventory and retirement in `root_set_lifecycle.rs` and
`root_set_finalize.rs`. Guard and sparse-aperture reservations live in
`guard_registry.rs` and `aperture_registry.rs`. These modules are layered
above the read-only page-table walker and mapping-commit backends. They do not
make an address space active, switch CR3, clear a PTE, reclaim intermediate
tables, release mapped data pages, or perform TLB invalidation.

The current implementation is a bootstrap/BSP facility. The caller must keep
all address-space metadata operations serialized through the shared lock and
must not enable APs or permit another CPU to mutate the target tree or owner
ledger without adding an SMP-safe lock protocol.

## Walker ABI

The read-only walker is called as
`paging_walk_virtual(RDI=PAGING_INFO *, RSI=linear address, RDX=resolver,
RCX=resolver cookie, R8=PAGING_RESULT *)`. The checked table resolver uses
`RDI=table physical address, RSI=PAGING_SPACE_CONTEXT *`. Keep the resolver
function and resolver cookie in the walker's RDX/RCX argument positions.

## ABI

`PAGING_SPACE_INFO` is 64 bytes and contains the target root physical address,
monotonic mapping generation, sorted mapping count/capacity, mapping-array
pointer, PCID, paging depth, activation generation, a saturating count of
failed detached-table release callbacks, and the physical address width copied
from the target `PAGING_INFO`. The failure counter occupies the former
reserved dword at offset 56; the record remains 64 bytes. A nonzero counter
prevents retired-root finalization.

`PAGING_SPACE_MAPPING` is a 40-byte record:

- virtual base and physical base, both 4-KiB aligned;
- page count, bounded to 65,536 pages per record;
- physical-page owner ID and the requested write/user/NX policy;
- valid flag and a zero reserved field.

`PAGING_SPACE_CONTEXT` is 80 bytes. It references the target and active
`PAGING_INFO` records, read-only table resolver, table-owner validator,
target-page owner/policy validator, cookies, and one shared serialization
lock. Callback contracts are documented in `kernel/rust/src/mm/records.rs` and the module
header. Callbacks must be trusted, bounded, and side-effect-free with respect
to CR0/CR3/CR4/EFER and page-table publication.

`PAGING_SPACE_MAP_REQUEST` is a 32-byte immutable input snapshot containing one
contiguous virtual range, physical range, page count, owner ID, and policy
flags.


## User-accessible mapping policy smoke — Milestone 207

The allocator-backed inactive-root startup smoke now exercises two distinct
user mapping policies. The lower two-page range is user-readable and
executable, with R/W clear and NX clear. A separate higher range is user
read/write and NX, with a one-page virtual hole between the ranges. The planner
and full commit backend set permissive user-capable ancestor entries while
preserving the requested leaf policy; paging_space_register_verified
independently verifies the exact U/S, R/W, and NX state through the walker.
The smoke unmaps all four leaves, verifies the gap and removed translations,
and reclaims the shared child-table chain. It retains the four caller-owned
data pages and the inactive root. No CR3 switch, TLB invalidation, ELF
population, or activation is performed.

## AP stack guard reservations

Milestone 88 adds the root-scoped guard registry described in
`docs/AP_STACK_GUARD.md`. Its public request ABI is the fixed 56-byte
`PAGING_GUARD_RESERVATION`; internal rows are 64 bytes and bind a guard page
to an exact AP stack extent and launch identity. A guard page is a virtual,
unmapped reservation, not an allocator-owned physical page.

The reservation API requires an inactive, unsealed address space, IF=0, a
valid mapping ledger, and the shared mutation lock. New reservations require
the guard and all stack PTEs to be absent. Exact re-registration is permitted
for the same launch identity during recovery. `paging_guard_check_range`
rejects overlapping planner requests, while `paging_space_register_verified`
repeats the check before publishing ledger rows. Release is allowed only after
the guard and all stack PTEs are proven absent. Invalid or busy registry state
fails closed.

## Initialization

`paging_space_init` requires a valid target and active paging context. The
roots must be different, both must use the same 4/5-level mode and address
widths, and the target root must be owned as `PAGE_OWNER_PAGE_TABLE`. It
reserves PCID 0 only. It rejects mapping-array overlap with the space info,
context, and either paging-info record, requires a canonical mapping-array
range, and initializes the bounded ledger while holding the shared lock.

## Registering a verified mapping

`paging_space_register_verified` accepts only 4-KiB leaves. It validates the
full canonical virtual range, the physical range against `MAXPHYADDR`, the
owner ID and policy flags, mapping capacity, and non-overlap with every
existing ledger record. For each page it:

1. checks that the target physical page is still owned by the requested owner
   and that the owner policy permits the requested attributes;
2. walks the target root through the ownership-checked read-only table
   resolver;
3. requires an exact physical translation, a present 4-KiB leaf, and exact
   effective write/user/NX permissions;
4. rejects global leaf entries because the address-space lifecycle uses PCID
   0 and cannot rely on a non-global flush to remove global translations.

The request is copied to a private stack snapshot before callbacks, preventing
callback-time mutation of the caller's request from changing the committed
ledger record. The live active architectural snapshot and target context are
revalidated after the callbacks and before the ledger is changed. Registration
requires interrupts disabled and the shared lock free. Successful insertion
keeps records sorted and increments the address-space generation.

This operation records a mapping already present in the target tree. It does
not create or edit page-table entries. All page-table writers for the same
address space must use the same serialization contract or provide stronger
external exclusion.

## Two disjoint inactive mapping ranges and independent unmap — Milestone 173

M173 extends the inactive-root startup smoke with four allocator-owned physical
pages mapped into two non-overlapping two-page virtual ranges. The ranges are
separated by one unmapped 4-KiB page but share the same PT and upper-level table
chain. `paging_space_register_verified` is called once per range; the ledger
must contain two sorted rows with exact virtual/physical bases and page counts.
Page walks independently verify all four translations and require the virtual
hole to remain absent.

The smoke removes the first page of range A, requiring only that row to trim
while range B remains unchanged. Removing A's final page deletes its ledger row
entirely, while both pages in B remain present and the shared page-table chain
remains allocated. The two pages in B are then removed in sequence: its row
trims to one page, and its final removal empties the ledger and reclaims exactly
`level_count - 1` child tables through the allocator-backed LIFO release journal.
The address-space generation advances to 3 after the two registrations and
then to 4, 5, 6, and 7 after the four unmaps.

All four `PAGE_OWNER_GENERIC` data pages and the inactive root remain owned.
The page-access registry is refreshed to the final allocator generation. The
root is not sealed or activated; no CR3 switch, TLB invalidation, data-page
release, or AP startup occurs. This is a lifecycle test, not activation proof.



The M173 implementation passed GitHub Actions run #789 (run ID `48918647297`) on commit `1279d88b2c473d99d8e306f0cf5466ea5615f583`. The run passed source/ABI/build-manifest audits, boot and artifact regressions, transactional build tests, ACPI/PCIe/AML/UEFI inventory tests, allocator/paging/address-space reference tests, native NASM assembly/link, OVMF/QEMU startup with the disjoint-range markers, NMI vector 2, machine-check vector 18, double-fault vector 8 via IST1, and final validation-outcome enforcement.

## Three-page interior unmap, ledger split, and reclamation — Milestone 172

M172 extends the inactive-root startup smoke to a three-page contiguous 4-KiB
mapping. After one ledger row is registered, the smoke unmaps the middle page.
The ledger must split into two sorted one-page rows representing the original
left and right leaves, while the shared PT and upper-level tables remain
linked and owned. Independent walks require the middle translation to be
absent and both outer translations to remain exact.

The smoke then removes the left page. The left row disappears, the right row
remains as one page, and the intermediate table chain must still not be
reclaimed. Removing the final right page empties the ledger and permits exactly
`level_count - 1` child-table pages to be detached and reclaimed through the
allocator-backed LIFO journal. The space generation advances once per
successful operation: registration at generation 2, then generations 3, 4,
and 5 after the three unmaps.

All three `PAGE_OWNER_GENERIC` data pages and the inactive root remain owned.
The page-access registry is refreshed to the final allocator generation. No
CR3 change, TLB invalidation, data-page release, root activation, or AP startup
is performed. The smoke exercises ledger split/trim/reclaim behavior only; it
does not make the partially populated root activation-ready.



The M172 implementation passed GitHub Actions run #773 (run ID `48917302435`) on commit `e88e3d9b9f59cd3d24f38d52cc9773f1a433630d`. The run passed source/ABI audits, host reference tests, native NASM assembly/link, OVMF/QEMU startup with the required three-page marker, NMI and machine-check delivery, double-fault/IST1 delivery, and final validation-outcome enforcement.

## Two-page unmap and child-table reclamation — Milestone 171

M171 extends the M170 startup smoke by exercising
`paging_space_unmap_page` twice against the same inactive root. The first
operation removes the lower of two adjacent 4-KiB leaves. Because the second
leaf still depends on the same PT and upper-level path, the operation must
trim the ledger row to one page and reclaim zero child tables. The smoke then
walks both addresses: the first must return `PAGING_ERROR_NOT_PRESENT`, while
the second must still translate to the exact second physical page.

The second operation removes the remaining leaf. It must leave the mapping
ledger empty, reclaim exactly `level_count - 1` child-table pages (PT through
the first child below the root), and leave the root allocated. The allocator
release callback uses the mapping transaction's table-page journal, so every
successfully released table removes the most recent journal entry. The smoke
requires an empty journal, zero `table_page_release_failures`, and zero
`leaked_count` before accepting the result.

Both data pages remain owned by the caller. The smoke revalidates both exact
`PAGE_OWNER_GENERIC` claims after unmap and refreshes the page-access registry
to the allocator's final generation. The mapping ledger progresses from one
two-page row at generation 2, to one one-page row at generation 3, to an empty
ledger at generation 4. The inactive root and its
`PAGING_SPACE_FLAG_TLB_FLUSH_REQUIRED` state are retained.

The alias verifier for page-table editing accepts the three page sizes
supported by the active-root walker (4 KiB, 2 MiB, and 1 GiB), but still checks
that the alias resolves to the exact requested table frame and has effective
present, supervisor, writable permissions. The target being removed is always
checked as an exact 4-KiB non-global leaf.

The smoke does not activate the target root, change CR3, invalidate a TLB,
release either data page, or start APs. It is not a complete kernel/boot/direct
map build or activation pipeline. The runtime path passed OVMF/QEMU and the
exception-delivery gates in GitHub Actions run #719 on implementation commit
`81435b8c8ad29326d11a9f00d4c7e0897dac113c`; the final documentation-inclusive
validation passed in GitHub Actions run #737 (run ID `48914977303`) on commit
`93621c730670e124dfbd52bc29f21f1e6ed93417`.

## Allocator-RAM direct-map installation in an inactive root — Milestone 174

M174 wires `direct_map_install` into startup after the M170 inactive-root
mapping/unmapping smoke succeeds. The installer builds the planned allocator-RAM
ranges only in the private inactive root. It uses 4-KiB leaves for physical
boundaries and 2-MiB leaves for aligned interiors. Each leaf commit is followed
by an independent walk of the target root that verifies the exact physical
translation, leaf size, supervisor writable/NX permissions, and PAT index zero;
global, PWT, and PCD attributes are rejected.

The commit backend allocates intermediate tables through the allocator's
table-page callbacks. The journal capacity is bounded by the allocator owner
ledger's 256-record limit, and preflight checks the estimated table budget
against free pages, available owner slots, and the final page-access registry
capacity (root + retained data pages + table pages) before the first leaf commit.
A dedicated ownership callback checks newly allocated table pages directly in
the allocator owner ledger while the paging mutation lock is held. The existing
page-access-backed validator remains in use for root-inventory and
address-space lifecycle paths. Every table page is separately resolved through
the active root's writable identity alias and checked for effective WB policy
before it is touched.

The installer uses a separate lock from the global paging mutation lock;
preflight acquires the global lock independently and preserves its return status
across lock release. A too-small journal or invalid ownership state is rejected
before page-table publication. A failure after any leaf is published marks the
inactive root partial and failed; that root must remain inactive and must not
be activated or reused.

On success, `DIRECT_MAP_INFO` remains `PLAN_ONLY` and
`DIRECT_MAP_INSTALL_INFO` records `BUILT_INACTIVE`. After every installer attempt, startup rebases the active-root
page-access registry to the current allocator generation and re-registers the
inactive root, the four retained mapping-smoke data pages, and every still-owned
table page from the allocation journal. Each row is published only after a
fresh active-root writable identity alias and effective-WB proof; the final
mapping count and allocator generation are checked independently. If this
reconciliation fails, the registry is invalidated and the installer is marked
failed rather than exposing a partially refreshed access ledger. The direct-map leaf extents themselves are not
represented in the per-root `PAGING_SPACE_INFO` mapping ledger or the active-root
page-access registry, so this is not an activation-ready address space. No CR3 switch, INVLPG, INVPCID, WRMSR, or other active CPU/TLB mutation is
performed. OVMF/QEMU startup validation requires the explicit installer success
marker before the kernel may report readiness.

## Complete boot-continuity build and lifecycle ledger registration — Milestone 175

M175 connects the ordered inactive address-space builder to startup. After the
M173 range-mapping/unmapping smoke and M174 allocator-RAM direct-map install,
`boot_map_install` maps the boot-continuity plan into the same candidate root.
The plan covers page-separated kernel image sections, boot-info, the retained
UEFI memory-map buffer, ACPI Reclaim/NVS ranges, and the GOP framebuffer.
Normal RAM uses WB/PAT0; the framebuffer uses verified UC/PAT3. Every
boot-continuity translation is independently re-walked for its identity
physical address, 4-KiB leaf size, supervisor permissions, W^X policy, cache
selector, and Global=0.

The Rust callback `address_space_build_validate_mapping_owner` routes ordinary
RAM to allocator ownership checks and user-image pages to the exclusive
claim validator. LAPIC and NVMe permit only supervisor writable NX mappings
inside the configured one-page LAPIC or two-page NVMe window. Commit still
checks the MMIO handle and cache policy. For boot ranges the callback matches
the ledger's permission bits, then passes the original flags, including the
framebuffer cache selector, to `boot_map_target_validate`.
The root's existing table-owner callback/cookie remains unchanged and
lock-independent for `paging_space_validate_pair`; commit backends retain
their stricter lock-owned table-owner validation. Before the boot-map commit,
the builder budgets the shared table-allocation journal and final
`PAGE_ACCESS_INFO` registry capacity.

Each planned boot-continuity extent is registered with
`paging_space_register_verified` in sorted, non-overlapping ledger order.
Extents larger than `PAGING_SPACE_MAX_PAGES_PER_MAP` are split into bounded
records. The build seal checks direct-map and boot-map installer accounting,
re-walks every boot-continuity range and its permissions/cache selector, then
publishes the build generation and `ADDRESS_SPACE_BUILD_FLAG_SEALED`.

After every build attempt, startup refreshes the active-root page-access
registry to the current allocator generation and registers the inactive root,
the four retained M173 smoke data pages, and every still-owned table page after
fresh writable identity-alias and effective-WB checks. Failed reconciliation
invalidates the registry and marks the build failed.

This is a populated and build-sealed candidate, not activation readiness. The
generic per-root lifecycle ledger still does not contain the allocator-RAM
direct-map leaf extents, and startup does not call
`address_space_build_prepare_activation` or
`paging_space_seal_for_activation`. The candidate root remains inactive.
No CR3 switch, TLB invalidation, AP startup, or hardware activation occurs.

M175 passed PR run
[#48930577909](https://github.com/Aurum15-gif/Project-Assembly/actions/runs/48930577909)
and push run
[#48930394877](https://github.com/Aurum15-gif/Project-Assembly/actions/runs/48930394877)
on head `ef8588c4b39fb5bf349741074125947d6edabec9`; both passed all 17
native-validation gates, including NASM/link, QEMU/OVMF boot with the
build/seal marker, NMI, machine-check, and double-fault/IST1. M175 was merged
to `main` at `c53b4a5bf49bb0b4bef2d50f31b8769cd385866b`.

## Two-page verified mapping in an inactive root — Milestone 170

The M170 startup smoke allocates one contiguous two-page `PAGE_OWNER_GENERIC`
extent and maps two adjacent 4-KiB leaves into the M168 inactive root. It plans
and commits the first leaf through the full intermediate-table backend. The
second plan observes an existing parent chain, reports `PAGING_PLAN_FLAG_VALID`
with `missing_level=0`, and is dispatched by
`paging_commit_map_full` to the existing single-leaf commit path; no additional
page-table page is allocated for the adjacent mapping.

After both leaves have been committed, the smoke calls
`paging_space_register_verified` once with `page_count=2`. The verifier checks
the owner and exact translation independently for each page before inserting
one sorted ledger row and incrementing the space generation once. Startup then
walks both virtual pages independently, verifies each exact physical address,
4-KiB leaf size, supervisor RW and NX state, and refreshes the page-access
registry for the root, both data pages, and every child table using fresh
active-root identity-alias and WB checks.

Before any leaf is committed, failure cleanup releases the entire two-page
allocator extent if its exact owner claim is still present. After either leaf
has been published, all potentially reachable data/table pages are preserved
and remain allocator-owned; no partial release is attempted. The root remains
inactive and never becomes activation-ready through this smoke.

This does not populate kernel/boot/direct-map regions, perform the complete
post-registration alias-guard scan, run the full build/seal pipeline, or
activate the address space. No CR3/TLB operation, AP startup, or AP mapping is
performed. GitHub Actions run #674 (run ID `48912240051`) passed on
implementation commit `19321e219884a49f338a16aad416d2b7bcc932d9`, including
native NASM assembly/link, ordered OVMF/QEMU boot, NMI, machine-check,
double-fault/IST1 delivery, and final outcome enforcement.

## Previous verified single-page inactive-root mapping — Milestone 169

Startup now allocates one PAGE_OWNER_GENERIC RAM page and maps it at one
controlled 4-KiB virtual address in the M168 inactive root. paging_plan_map_4k
first produces a read-only plan and must identify the root's first missing
parent. paging_commit_map_full then allocates each missing intermediate
table through allocator callbacks. Each table is required to be an exclusive
PAGE_OWNER_PAGE_TABLE claim, receives a separately verified active-root
writable WB alias, and is zeroed before any parent link is published.

The full commit re-plans while holding the shared mutation lock, revalidates
the active paging snapshot, ownership and aliases, checks every link slot is
still zero, and runs the current MMIO/cache-policy gate before the commit point.
Only then does it publish parent links and the 4-KiB leaf. Any failure before
that point leaves the root unchanged and releases the unique unlinked table
allocations in reverse order; a failed release remains an owned leak.

After publication, paging_space_register_verified independently verifies
the target page's owner, physical translation, leaf size, and requested
permissions before inserting exactly one mapping-ledger row. Startup performs
a second target-root walk of the leaf and refreshes the page-access registry
at the final allocator generation, registering the root, data page, and
intermediate tables only after fresh active identity-alias and WB checks.

This remains a one-mapping construction smoke. The root is inactive and
not activation-ready; there is no kernel/boot/direct-map population, complete
build/seal or post-registration alias-guard scan, CR3/TLB operation, or AP
mapping. If a post-commit ledger or verification step fails, reachable pages
are deliberately retained and the root is not activated.

## Previous runtime empty inactive-root bootstrap — Milestone 168

Startup now executes a bounded bootstrap of one allocator-owned empty root.
The physical allocator reserves one page as `PAGE_OWNER_PAGE_TABLE`. Before
dereferencing the page, the smoke walks its physical identity address through
the active firmware root and checks exact translation, present/effective
writable supervisor access, and a PAT index-zero selector. It independently
proves effective WB memory type with the live PAT/MTRR verifier.

Only after those proofs does the smoke reinitialize the page-access registry
to the current allocator generation, register the exact identity alias, and
call `page_access_zero_owned`. It checks all 512 qwords of the root page are
zero through that verified alias. The new target `PAGING_INFO` is copied from
the active mode snapshot, given the allocated root/CR3 base, and has
`PAGING_FLAG_UEFI_IDENTITY_VALIDATED` cleared. An inactive descriptor is
published to the sealed root inventory with an allocator-backed table-owner
validator. The inventory count and generation must each advance exactly once.

The smoke then fills a separate `PAGING_SPACE_CONTEXT` for the target root
and calls `paging_space_init` with caller-owned mapping storage. It verifies
a valid, unsealed, never-activated space with `TLB_FLUSH_REQUIRED`, generation
1, and zero mapping rows. The root remains allocated and registered after the
smoke succeeds.

This is a bootstrap of an empty root only. It does not install mappings or
allocate child page tables, execute `address_space_build_inactive`, complete
the build/seal pipeline, or perform a second full alias-guard scan after root
registration. Consequently the new root is not activation-ready. No CR3 or
TLB change, AP resource mapping, INIT/SIPI, or AP execution is involved.

GitHub Actions run #645 (run ID 48906668501) passed on commit
`aa97e6fcd127e1220229fbd1dd274abc96497b0d`. The native build and OVMF/QEMU
boot passed, with the root-registration serial marker preceding the idle-loop
marker. All host-validation groups and NMI/MCE/double-fault/IST1 delivery
tests passed, as did final CI outcome enforcement.

## Runtime active-root rejection guard — Milestone 167

Startup now invokes paging_space_init once with two distinct PAGING_INFO
records whose root_physical fields both identify the currently active firmware
CR3 root. The call must return PAGING_SPACE_ERROR_ACTIVE_ROOT. The test checks
that PAGING_SPACE_INFO remains invalid and reports that exact error, while all
sentinel fields in the caller-provided PAGING_SPACE_MAPPING row remain
unchanged.

This probe specifically verifies the root-identity gate, not merely rejection
of aliased control-block pointers: the target metadata record is a separate
copy of the active paging snapshot. The API therefore reaches its explicit
active-root rejection before acquiring the global mutation lock or clearing
the mapping array. No map callback, page-table writer, table allocator,
address-space seal, CR3 change, or AP launch is involved.

GitHub Actions run #630 (run ID 48905013014) passed on commit
cea05364bc68b7a9d29bdda9f4685538d888483c. Native NASM assembly/link and
OVMF/QEMU boot passed; the serial log records the active-root rejection
before the idle-loop marker. All five host-validation groups, NMI/vector-2,
machine-check/vector-18, and double-fault/vector-8 via IST1 tests passed, as
did final CI outcome enforcement.

The result is limited to a live rejection test. It does not construct or
register a private inactive root, commit an AP mapping, or exercise the
successful paging-space registration path. The active firmware root remains
untouched and AP startup remains disabled.

## Unregistering after a separate unmap

`paging_space_unregister_unmapped` accepts only an exact match for one whole
ledger record. It keeps the physical owner claim in force while it checks each
page. The read-only walker must return `PAGING_ERROR_NOT_PRESENT` for every
virtual page, and the target validator must still confirm ownership. The live
context is rechecked before the record is removed.

This is intentionally a *post-unmap bookkeeping operation*. It does not clear
PTEs, issue `INVLPG`/`INVPCID`, perform a CR3 reload, reclaim empty page-table
pages, or release the physical data pages. For one-page unmapping of a never-activated root, use
`paging_space_unmap_page`, which couples the PTE clear, empty-table pruning,
and ledger trim/split/removal under one lock. It needs no TLB invalidation
because that root has never been loaded and global leaves are rejected. The
mapped data page remains owned by the caller. Active or previously activated
address spaces require a different TLB-shootdown backend and are rejected here.

## Sealing and future activation

`paging_space_seal_for_activation` takes the caller's expected generation.
Under the shared lock it rechecks the generation, live active-root snapshot,
ledger consistency, and the required flush flag. On success it increments the
activation generation and permanently sets `SEALED` while preserving
`TLB_FLUSH_REQUIRED`.

The current ABI supports PCID 0 only. A future activation backend must perform
the architecturally correct non-global PCID-0 flush (including a CR3 load with
the no-flush bit clear when PCIDE is enabled), account for global mappings and
PGE policy, and verify that the root's ownership/lifecycle token remains valid.
This function itself does not flush, change CR3, or mark the space active.
Once sealed, mapping registration and ledger unregistration are rejected.

## Validation status

The Python tests are a reference model for the policy and failure semantics;
they do not execute the NASM routines. `make check` includes source/ABI/build
integration checks, the reference tests, Python compilation, and shell syntax
checks. Native assembly/link and QEMU/OVMF tests remain mandatory once NASM and
UEFI firmware tooling are available. The module is linked into the kernel but
is not called by startup; the active firmware page tables remain untouched.

## Retired-space finalization

After retirement, callers may remove mappings through the checked unmap path.
A detached intermediate table whose release callback fails increments
`table_page_release_failures` and remains allocator-owned. Once the ledger is
empty, all intermediate tables have been pruned, and the root page contains 512
zero entries, `paging_root_set_finalize_retired` can release the root page and
remove its descriptor from the root inventory. It then marks the info record
DESTROYED; caller-owned metadata may be freed only after successful return.
The finalizer does not perform the unmaps or recursively drain a populated
root. See `docs/PAGING_ROOT_DESTROY.md` for the full contract.


## Final allocator-RAM direct-map revalidation — Milestone 177

M177 independently re-walks the entire allocator-RAM direct map at both the
address-space build seal and the activation-readiness boundary. For every
planned extent it checks the target root, exact virtual-to-physical mapping,
expected 4-KiB boundary / 2-MiB interior leaf size, Present/Writable/NX,
supervisor-only access, PAT index zero, and Global=0. The complete physical
extent must still pass the live effective-WB PAT/MTRR verifier. Range order,
extent totals, installer leaf counts, and committed bytes must agree.

The generic lifecycle ledger remains limited to verified 4-KiB leaves and
continues to omit the 2-MiB direct-map leaves. M177 does not claim those large
leaves are generically unmap-able or lifecycle-registered. The candidate root
remains inactive and no CR3/TLB operation is performed.


## Guard reservations and the activation-flush flag

A newly initialized inactive address space normally carries
PAGING_SPACE_FLAG_TLB_FLUSH_REQUIRED. Guard-page reserve/release operations
validate that the root is inactive, unsealed, and not retiring, but they allow
this normal activation-flush state and preserve it unchanged. Reserving a
virtual guard does not edit a PTE or make the root safe to activate without the
required PCID-0 flush. Sealed, previously activated, retiring, and destroyed
roots remain ineligible.
