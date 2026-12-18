# Permanent RAM direct-map installer — Milestone 31

## Scope and non-goals

`direct_map_install` constructs a permanent-looking RAM direct-map subtree in a
kernel-owned **inactive** paging root. It does not activate that root, change
CR0/CR3/CR4/EFER, write PAT or MTRRs, invalidate a TLB, or register a physical
the direct-map leaf extents as an active-root physical-access window. The original `DIRECT_MAP_INFO` record remains
`VALID | PLAN_ONLY`; only `DIRECT_MAP_INSTALL_INFO` receives
`BUILT_INACTIVE` after every leaf has been independently verified.

M174 wires the installer into BSP startup after the M173 inactive-root
mapping/unmapping smoke succeeds. The supplied target root is exclusive,
kernel-owned, inactive, and never previously activated. The call runs with
interrupts disabled, APs offline, and no concurrent page-allocator mutations;
callbacks and metadata remain stable for the whole operation. The installer
lock serializes installer callers, while preflight independently acquires and
releases the global paging mutation lock before per-leaf commits.

## Mapping policy

The installer consumes the sorted, non-overlapping allocator-RAM extents
produced by `direct_map_plan_build` after the effective PAT/MTRR verifier has
proved WB behavior for every complete extent.

Each extent is split into:

- A leading 4-KiB prefix up to the next 2-MiB physical boundary.
- A 2-MiB-aligned interior mapped with 2-MiB PDE leaves.
- A trailing 4-KiB suffix.

Ranges that are too short for a 2-MiB leaf are mapped entirely with 4-KiB PTEs.
Physical holes remain unmapped. Every leaf is supervisor-only, writable, NX,
uses PAT index zero, and is checked to have its Global bit clear. The installer
rejects large-page demotion and does not map MMIO, firmware-reserved, or
non-allocator memory.

## Preflight and page-table budget

`direct_map_install_estimate` calculates the exact leaf mix and the
intermediate-table count for an initially empty target hierarchy (the root
page itself is already allocated). It counts unique virtual address buckets:

- One PD page for each 1-GiB bucket.
- One PDPT page for each 512-GiB bucket.
- In five-level mode, one PML4 page for each 256-TiB bucket.
- One PT page for each 2-MiB bucket that contains 4-KiB boundary leaves.

Sorted discontiguous ranges share table pages when they occupy the same
hierarchy bucket. Preflight checks free-page count, owner-ledger slots, the table-allocation
journal, and the final page-access registry budget (root + four retained
mapping-smoke data pages + all new table pages). It also checks metadata alias
separation, paging mode, physical-address width, target-root ownership, and the
current active paging snapshot before allowing construction.

For a single aligned 16-GiB extent beginning at physical address zero, the
reference model expects 8,192 2-MiB leaves and 17 intermediate pages for
four-level paging (16 PD + 1 PDPT). Five-level paging adds one PML4 page, for
18 intermediate pages. The root itself is not included in these counts.

## Commit and verification

The installer walks physical extents in ascending order. For each leaf it:

1. Requests a read-only mapping plan with the direct-map target validator.
2. Calls `paging_commit_map_full`, which allocates and zeroes only missing
   intermediate tables, verifies their owners and writable aliases, and
   publishes that single leaf into the inactive root.
3. Records the successful publication in the install status before the
   independent verification walk, so a verification failure cannot be
   misreported as a clean failure.
4. Walks the target root again and checks the translated physical base, leaf
   size, effective Present/Writable/NX permissions, supervisor permission,
   PAT index zero, the expected PS bit, and Global=0.

The installer revalidates active CR0/CR3/CR4/EFER state and relevant paging
flags against the target context during preflight. It takes a dedicated install
lock; preflight additionally acquires the global paging mutation lock and
preserves its return status across lock release. Each commit serializes through
the global lock. The caller must still ensure no other CPU can activate or edit
the target root and that the allocator cannot be modified concurrently.

## Failure semantics

A failure before the first published leaf returns `FAILED`. If any later leaf
fails, or if the post-commit walk cannot verify a just-published leaf, the
installer returns `PARTIAL | FAILED` and preserves accurate committed-leaf and
committed-byte counters. It does not attempt to unwind thousands of already
published mappings. A partial root is permanently ineligible for activation;
the caller must destroy the whole inactive root tree and reclaim its owned
pages through a separate audited teardown path.



After every installer attempt, startup rebases the active-root page-access
registry to the allocator's current generation and re-registers the root, the
four retained smoke data pages, and all still-owned table pages after fresh
writable identity-alias and WB checks. If that reconciliation fails, startup
invalidates the registry and marks the installer failed.

The installer never clears `DIRECT_MAP_FLAG_PLAN_ONLY`, never publishes the
new root to hardware, and never claims that its prospective virtual addresses
are usable. A successful result only states that a complete mapping tree was
constructed and verified in an inactive root.

## Validation status

`tools/test_direct_map_install.py` covers aligned and unaligned extents, holes,
16-GiB sizing, 1-GiB/512-GiB/256-TiB bucket boundaries, owner/journal/access
registry budgets, leaf permissions, preflight lock ownership, return-value
preservation, and clean/partial failure states. Source checks cover startup
context wiring and the post-install page-access registry generation/count
checks.

M174 passed GitHub Actions PR run
[#48921362494](https://github.com/Aurum15-gif/Project-Assembly/actions/runs/48921362494)
and push run
[#48921359646](https://github.com/Aurum15-gif/Project-Assembly/actions/runs/48921359646)
on head `3da839c81ba12787bbabd64421a1c251bbe034c9`. Both runs passed host
regressions, NASM assembly/link, OVMF/QEMU boot with the installer and
access-registry marker, NMI, machine-check, double-fault/IST1, and final
outcome enforcement. The milestone was merged to `main` at
`4354886e976cd8b840749ed6ae3f01c9ec244045`. Physical-hardware testing remains
outstanding; do not treat the inactive root as activation-ready.


M175 uses the M174 direct-map installation as the first stage of the ordered
inactive address-space build. It then installs boot-continuity identity ranges
and registers those ranges in the per-root lifecycle ledger. The direct-map
leaves themselves remain outside that generic ledger, so this does not make the
candidate root activation-ready. See `docs/BOOT_CONTINUITY_MAP.md` and
`docs/PAGING_SPACE.md`.


## Final-boundary direct-map rewalk — Milestone 177

M177 adds address_space_build_verify_direct_mappings to the ordered
address-space builder. It independently validates the direct-map plan and
installer result, checks the target root and exact committed-byte/leaf totals,
then walks every planned leaf again. It follows the installer's deterministic
4-KiB prefix, 2-MiB interior, and 4-KiB suffix split, requiring exact physical
translation and page size, supervisor writable/NX permissions, PAT index
zero, and Global=0. Effective WB is re-proved over each complete physical
extent using the live PAT/MTRR verifier.

The verifier runs once during address_space_build_seal and again at the
activation-readiness boundary, before the boot-continuity rewalk and aggregate
transition audit. Installer counters therefore cannot conceal later PTE
drift. The direct-map ranges remain intentionally outside the generic
4-KiB-only lifecycle ledger; this milestone does not add large-page unmap or
change that ledger's semantics. It does not activate CR3 or alter TLB state.
