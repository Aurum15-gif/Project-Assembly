# Verified physical access registry — Milestone 20

## Purpose and trust boundary

The page allocator stores physical addresses as numbers. A physical address is
not automatically a valid C/assembly pointer in the kernel's current virtual
address space. The project currently has no page-table manager and continues to
run under the firmware-provided bootstrap mapping.

`PAGE_ACCESS_INFO` provides a bounded registry for linear physical-to-virtual
windows. It is deliberately a **trusted paging-backend interface**: a future
paging module must walk the active page tables and verify every page in a range
before it calls `page_access_register_verified`. The verifier must confirm:

- The translation is present for every page in the requested interval.
- Every translation is writable at the current privilege level.
- The physical target is allocator-owned normal RAM, not MMIO or a reserved type.
- The effective memory type is write-back (WB), suitable for normal RAM writes.
- The virtual mapping is linear across the whole registered interval.

The registry checks ownership again, but it cannot independently prove PTE
contents. Calling the registration function without that prior page-table
verification violates its contract. No current code calls it.

## Bounded ABI

`include/page_access.inc` defines a 32-byte `PAGE_ACCESS_INFO` and 32-byte
`PAGE_ACCESS_RANGE`, with a maximum of 256 mapping records. Each record contains
virtual base, physical base, page count, owner ID, and the required flags
(PRESENT, WRITABLE, NORMAL_RAM, WRITE_BACK, and VALID). Virtual windows are kept
sorted and may not overlap. Physical aliases are representable, but the zero API
rejects a request covered by more than one alias as ambiguous.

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
canonical 48-bit virtual addresses and endpoints, page alignment, overflow,
complete containment in one owner-ledger record, mapping-table integrity,
virtual ordering, and non-overlap. The function marks the mapping VALID,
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

Current source captures CR0/CR3/CR4/EFER and includes a resolver-gated
read-only page-table walker, but no trusted table-page resolver is integrated.
The registry is initialized but does not register any mapping or call the zero routine. Consequently, no physical page is zeroed at boot by this
milestone. The API remains unavailable until the real paging backend exists.

## Concurrency and invalidation

Allocator and registry mutations must be serialized. The current bootstrap is
single-processor with interrupts disabled; it has no SMP lock. Any future
page-table unmap, permission change, cache-type change, or remap must also
invalidate the affected registry entries before the old mapping is reused. This
milestone ties invalidation to allocator generations, but a per-mapping VM
invalidation mechanism remains future work.

## Validation

`tools/test_page_access.py` models owner checks, verified-registration contract,
canonical ranges, overlap rejection, stale-generation invalidation, unique
mapping resolution, and a preflight of every page before the model zeroes any
backing storage. These Python tests do not execute the NASM implementation.
NASM, QEMU, and OVMF are unavailable in the current workspace; both the page-access and paging assembly are not yet assembled, linked, or boot-tested. See `docs/PAGING.md` for the resolver contract and walker limits.
