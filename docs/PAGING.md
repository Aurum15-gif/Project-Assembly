# Read-only paging inspection — Milestone 21

## Scope and runtime state

The kernel now captures the active x86-64 paging state and contains a bounded,
read-only page-table walker. It does not build or replace page tables, change
CR0/CR3/CR4/EFER, write page-table entries, or invalidate TLB entries.

`paging_capture_context` reads CR0, CR3, CR4, and IA32_EFER after CPU discovery.
It verifies that paging, PAE, and long mode are active; accepts physical
address widths from 32 through 52 bits; and selects the active canonical width
and walk depth from CR4.LA57 (48-bit/four-level or 57-bit/five-level). It
records NXE, PCID, CR0.WP, global-page support, and 1-GiB-page capability. This
is a snapshot of firmware-established state, not proof that the root page can
currently be dereferenced.

Startup captures this context for diagnostics, but does not walk the tables.

## Trusted table-page resolver

A physical address from CR3 is not a C/assembly pointer. UEFI has not supplied a
contract that makes every page-table physical address identity-mapped, so the
walker refuses to dereference those values directly.

`paging_walk_virtual` therefore requires a resolver callback:

- Input `RDI`: physical base of the required page-table page, 4-KiB aligned.
- Input `RSI`: caller-provided resolver cookie.
- Return `RAX`: canonical, 4-KiB-aligned virtual alias of the complete,
  supervisor-readable 4-KiB table page; zero means unavailable.

The callback must independently guarantee that the returned alias really
maps the requested physical page, is stable for the duration of the walk, is
normal readable RAM rather than MMIO, and cannot fault when read. The walker
can check the alias's canonicality and alignment, but cannot prove that the
alias translates to the requested physical page. The callback is a trusted
backend boundary, not an untrusted input parser.

## Walk behavior

The walker handles four-level and five-level paging, 4-KiB leaves, 2-MiB
leaves, and 1-GiB leaves when CPUID reports support. It checks canonical linear
addresses, present bits, physical-address bits above MAXPHYADDR, NX use against
EFER.NXE, huge-page placement, and huge-page alignment. It aggregates effective
present, writable, user, and no-execute permissions across the path and returns
the translated physical address, leaf size, raw leaf entry, and effective
permission flags.

The walker does not calculate effective cache type from PAT/MTRR, does not
resolve protection-key or SMEP/SMAP policy, and does not handle memory
-encryption address attributes. A caller must not use the result alone to
register a writable write-back normal-RAM window. That still requires separate
memory-map classification, cache-type analysis, access-policy checks, and a
trusted resolver.

The resolver must also be callable in the current address space and must not
mutate paging state. The bootstrap is single-processor with interrupts disabled;
concurrent page-table mutation and SMP synchronization are not implemented.

## ABI

`include/paging.inc` defines:

- `PAGING_INFO`, 64 bytes: captured control state, CR3 root physical address,
  active virtual width, physical width, level count, capability flags, and last
  error.
- `PAGING_RESULT`, 32 bytes: translated physical address, leaf page size, raw
  leaf entry, and aggregated access flags.

`paging_capture_context` takes `RDI=PAGING_INFO *`, `RSI=CPU_INFO *`, and returns
zero on success. `paging_walk_virtual` takes `RDI=PAGING_INFO *`, `RSI=linear
address`, `RDX=resolver function`, `RCX=resolver cookie`, and `R8=PAGING_RESULT *`.
Both use the System V AMD64 calling convention.

## Validation and limitations

`tools/test_paging.py` is a Python reference model covering four/five-level
walks, permission aggregation, large pages, canonicality, missing resolver
aliases, non-present entries, NXE, MAXPHYADDR, and huge-page alignment. The
source checks verify ABI layouts, build integration, read-only control-state
use, and that the walker is not called before a trusted resolver exists.

These tests do not execute the NASM walker. NASM is unavailable in the current
workspace, so assembly and link validation remain outstanding. QEMU/OVMF and
physical-hardware boot tests have not been run. Until those tests are complete,
the page-table walker must remain disconnected from page-access registration
and the page-zeroing API must remain unused.
