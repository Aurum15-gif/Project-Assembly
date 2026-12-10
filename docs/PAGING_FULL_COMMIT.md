# Transactional missing-table construction — Milestone 25

## Scope

`paging_commit_map_4k_full` extends the existing inactive-root page-table commit
path to plans that report a missing intermediate table. It creates only the
missing 4-KiB tables needed for one 4-KiB mapping. The maximum is four new pages
for a five-level root. A plan whose path already reaches a PT is delegated to
`paging_commit_map_4k`.

The target tree must be kernel-owned, exclusive, inactive, and not concurrently
modified except by writers using the same serialization lock. This API does not
activate CR3, alter a firmware-owned active hierarchy, unmap, demote huge pages,
or install writable aliases in the page-access registry. It is not called at
startup.

## Allocation callback ABI

`PAGING_TABLE_ALLOC_CONTEXT` is 40 bytes:

| Field | Meaning |
|---|---|
| `allocate_page` | `RDI=PAGE_OWNER_PAGE_TABLE`, `RSI=cookie`; returns `EAX=1`, `RDX=physical page base` on success, or `EAX=0` with no allocation |
| `allocate_cookie` | Opaque allocator context |
| `release_page` | `RDI=physical page`, `RSI=PAGE_OWNER_PAGE_TABLE`, `RDX=cookie`; returns `EAX=1` only after exact release |
| `release_cookie` | Opaque release context |
| `flags` | Must equal `PAGING_TABLE_ALLOC_CONTEXT_VALID` |
| `reserved` | Must be zero |

A successful allocation must return one new, unique, 4-KiB-aligned page claimed
under `PAGE_OWNER_PAGE_TABLE`, inside the active CPU's physical-address width,
and eligible as normal WB page-table RAM. It must not return the target page,
root page, existing parent, or any page already returned by this transaction.
The allocation callback must be independently serialized with the physical
allocator and must not re-enter the paging commit backend. A failed callback
release leaves the page owned and unlinked; the backend reports
`PAGING_ERROR_COMMIT_ROLLBACK` rather than hiding a leak.

The base `PAGING_COMMIT_CONTEXT` remains responsible for root/parent/page owner
validation, writable-alias resolution, and per-tree page-table serialization.
Its owner callback must recognize each new page as an exclusive, unlinked
`PAGE_OWNER_PAGE_TABLE` allocation.

## Transaction sequence

1. Validate the base context, allocator callbacks, plan shape, paging depth,
   missing level, root/parent alignment, and every root-to-leaf index.
2. Verify the live CR0/CR3/CR4/EFER snapshot. Reject a target root whose physical
   root matches the currently active CR3, including PCID-independent root bits.
3. Require local interrupts disabled and acquire the shared inactive-tree lock
   with a non-blocking atomic compare/exchange.
4. Re-run `paging_plan_map_4k` and compare the complete 112-byte plan. Verify
   ownership of the inactive root and existing parent table.
5. Obtain the existing parent table's writable alias and independently walk it
   through the active root. Require exact physical translation, present,
   supervisor, and effective RW permissions. The alias callback separately
   guarantees normal WB cache policy.
6. Allocate `missing_level - 1` fresh table pages. For each, verify alignment and
   physical width, validate owner state, resolve and walk a writable alias, then
   zero all 512 entries. No table is linked into the inactive root during this
   preparation phase.
7. Recheck active architectural state, regenerate and compare the full plan,
   revalidate root/parent/new-page ownership and writable aliases, and verify
   that every parent link slot and the final leaf slot remain exactly zero.
8. Issue a memory fence, publish the new parent links from the existing parent
   toward the new PT, install the final leaf PTE, and fence again. No callback or
   failure-capable operation follows the first link store.

The new parent entries receive P/RW/US/NX restrictions matching the requested
leaf mapping; they do not widen the requested effective permissions. The new
page tables are fully zeroed before any link is published. The operation creates
only 4-KiB leaves and never replaces a present mapping.

## Rollback and TLB policy

Any failure before publication releases allocated pages in reverse order. If a
release callback fails, the remaining page is a safe unlinked leak and the API
returns `PAGING_ERROR_COMMIT_ROLLBACK`. The existing tree has not been modified
by the backend before publication. Once publication begins, all preconditions
have passed and the routine performs only aligned qword stores into preverified
WB writable aliases.

The target root must be inactive and exclusive. In addition, the owner/lifecycle
callback must prove that the address space has never been activated, or that its
next activation will flush every translation associated with its PCID. Merely
being inactive now does not prevent stale tagged TLB entries from an earlier
activation. The current project has no address-space activation/PCID manager, so
this remains an external precondition. The routine does not execute `INVLPG`,
modify CR registers, write EFER, or switch CR3.

## Validation boundary

`tools/test_paging_full_commit.py` is a Python reference model. It covers four-
and five-level table creation, variable missing depth, owner and writable-alias
validation, zero-before-link, final plan and empty-slot revalidation, callback
allocation failure, reverse rollback, failed release/leak reporting, stale
context, inactive-root rejection, IF/lock policy, and absence of TLB operations.
These are reference tests; they do not execute the NASM implementation. NASM is
not installed in the current workspace, so the source has not yet been assembled
or linked. QEMU/OVMF and physical hardware tests remain outstanding.
