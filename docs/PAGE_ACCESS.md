# Verified physical access registry — Milestone 87 revision

## Purpose and trust boundary

The page allocator stores physical addresses as numbers. A physical address is
not automatically a valid C/assembly pointer in the kernel's current virtual
address space. The project continues to run under the firmware-provided active root; the
inactive address-space construction path is not activated. The AP resource
initializer is the current trusted caller of the registration API. It walks
the active root independently and verifies every page before registration.

`PAGE_ACCESS_INFO` provides a bounded registry for linear physical-to-virtual
windows. It is deliberately a **trusted paging-backend interface**. The
verifier must confirm:

- The translation is present for every page in the requested interval.
- Every translation is writable at the current privilege level.
- The physical target is allocator-owned normal RAM, not MMIO or a reserved type.
- The effective memory type is write-back (WB), suitable for normal RAM writes.
- The virtual mapping is linear across the whole registered interval.

The registry checks ownership again, but it cannot independently prove PTE
contents. Calling the registration function without that prior page-table and
cache-policy verification violates its contract. The opt-in AP resource
initializer is the current trusted caller; startup does not invoke it.

## Bounded ABI

`include/page_access.inc` defines a 40-byte `PAGE_ACCESS_INFO` and 32-byte
`PAGE_ACCESS_RANGE`, with a maximum of 256 mapping records. The information
record stores the active virtual-address width (48 or 57 bits) so canonical
checks are mode-correct. Each range record contains
virtual base, physical base, page count, owner ID, and the required flags
(PRESENT, WRITABLE, NORMAL_RAM, WRITE_BACK, and VALID). Virtual windows are kept
sorted and may not overlap. A physical page may be registered through only
one access window: exact duplicate registration is idempotent, but any virtual
or physical overlap with a different tuple is rejected. This avoids ambiguity
when selecting the virtual address used for zeroing.

`PAGE_ACCESS_INFO.allocator_generation` captures the allocator mutation epoch.
The 72-byte `PAGE_ALLOCATOR_INFO` starts at generation 1 and increments it after
every successful claim or release. It will not wrap at `UINT64_MAX`. If an
access operation sees an epoch mismatch, old mappings are unusable. The next
verified registration drops the stale records and begins a new epoch.

## Operations

### `page_access_init`

Initializes an empty registry after `page_allocator_init`. Boot startup does not
invent any mapping; the registry contains no access windows initially.

### `page_access_register_verified`

Accepts a virtual base, physical base, page count, and owner ID. It validates
canonical 48- or 57-bit virtual addresses and endpoints, page alignment,
overflow, complete containment in one owner-ledger record, mapping-table
integrity, virtual ordering, and virtual/physical non-overlap. Exact duplicate
registration succeeds without consuming another row. The function marks the mapping VALID,
PRESENT, WRITABLE, NORMAL_RAM, and WRITE_BACK only because it is documented as
an entry point reserved for the trusted page-table backend that must have
verified those properties first.

### `page_access_zero_owned`

Requires a current allocator generation, exact ownership by the supplied owner
ID, and one unambiguous registry entry containing the entire physical request.
It computes the virtual alias, validates canonical endpoints again, then zeros
512 qwords per 4 KiB page through that alias. Requests without a registered
window, with stale ownership, wrong owner, invalid mappings, or ambiguous
aliases fail without writing memory.

The AP resource initializer now supplies the trusted proof path. It captures
the active paging context again under the BSP page-table mutation lock, obtains
prospective aliases from the direct-map plan, then walks every 4-KiB virtual
page through the active root. Each walk must resolve to the exact allocated
physical page with effective PRESENT and WRITABLE permissions, supervisor
access, and PAT index zero. NX is not required on this inherited active-root
alias; the AP stack and CPU-local mappings in the inactive target root remain
RW/NX. The cache-policy helper independently
confirms effective WB under the captured MTRR/PAT state and rechecks live PAT
and CR0 cache controls.

Both complete extents are verified before either registry row is published.
The initializer preflights existing registry rows in both virtual and physical
space, then registers the exact AP stack and CPU-local windows and calls
`page_access_zero_owned` for each full page extent. The current startup path
does not invoke this opt-in initializer, so no AP resource pages are zeroed at
boot by this code path.

## Concurrency and invalidation

Allocator, paging, and registry mutations must be serialized. The initializer
requires IF=0, BSP ownership of the shared paging mutation lock, and no pending
SMP reclamation barrier. Any page-table unmap, permission change, cache-type
change, or remap must invalidate the affected registry entries before the old
mapping is reused. This interface ties invalidation to allocator generations,
but a per-mapping VM invalidation mechanism remains future work. The
initializer also requires the caller to provide the bounds of the complete BSP
call stack and excludes that stack from every candidate zeroing alias.

## Runtime verification — Milestone 166

The BSP QEMU startup smoke now exercises the fail-closed portion of the real
page_access_zero_owned routine against two actual allocator-owned AP extents.
It initializes an empty access registry at the post-allocation epoch, then
requires the stack and CPU-local zero requests to fail with
PAGE_ACCESS_ERROR_NOT_MAPPED. The tests verify the mapping count remains zero
and that the allocator generation/owner ledger are unchanged by those rejected
operations. After releasing the extents, the registry is reinitialized at the
final allocator epoch.

GitHub Actions run #619 (run ID 48904078421) passed on commit
99cfac6d1211669712c34adbd8941b9e1b3f8921, including native assembly/link,
OVMF/QEMU boot with both smoke diagnostics, and final CI enforcement.

This is a negative-path runtime test only. It does not exercise
page_access_register_verified, a successful zero, or the complete AP resource
initializer's active-root PTE/cache-policy verification path. The existing
Python tests continue to cover successful zeroing in a reference model; no
claim is made that the successful NASM zero path has been executed.

## Runtime verified root-page zero — Milestone 168

M168 extends the active-root alias/zero contract with one page-table-owned root
page. The BSP smoke allocates that page, resolves its active identity alias
through the UEFI identity resolver, checks exact physical identity and
supervisor RW permissions, verifies PWT/PCD/PAT selector zero, and proves
effective WB with the live cache-policy verifier. Only then does it rebase
`PAGE_ACCESS_INFO` to the post-allocation generation, register the exact
one-page identity alias, and call `page_access_zero_owned`. All 512 root
entries are read back through the verified alias and required to be zero.

This is the one successful NASM runtime use of
`page_access_register_verified` and `page_access_zero_owned` currently
executed by startup. It accesses only the empty inactive-root page; it does
not zero AP stack or CPU-local pages, install a direct map, or make the new
root activation-ready. The access row remains valid for the root page because
the allocator does not mutate after the smoke.

GitHub Actions run #645 (run ID 48906668501) passed on commit
`aa97e6fcd127e1220229fbd1dd274abc96497b0d`. The ordered QEMU log confirms
the empty inactive root was registered before idle; all native, host, and
exception-delivery checks passed.

## Validation

tools/test_page_access.py models owner checks, 48/57-bit canonical ranges,
exact-idempotent registration, virtual/physical overlap rejection,
stale-generation invalidation, unique mapping resolution, and zero-before-use
preflight. tools/test_ap_trampoline_resource_initialize.py adds reference and
source-contract coverage for active-root identity, PTE and cache proofs,
metadata/call-stack disjointness, registry preflight, and two-extent
zero-initialization order. These Python tests remain reference and source
contracts; the hosted M166 QEMU smoke separately executes the real
empty-registry rejection path described above. See docs/PAGING.md for the
resolver contract and walker limits.
