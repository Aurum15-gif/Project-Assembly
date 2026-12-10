# x86-64 paging inspection, UEFI resolver, map preflight, and inactive-root commit — Milestone 24

## Captured paging context

`paging_capture_context` reads CR0, CR3, CR4, and IA32_EFER after CPUID
capability discovery. It verifies active paging, PAE, and long mode; validates
the reported physical-address width; and selects four-level/48-bit or
five-level/57-bit paging from CR4.LA57. It records NXE, PCID, CR0.WP,
global-page support, and 1-GiB-page capability. No control register is written.

## UEFI identity resolver

The UEFI x64 boot handoff specifies that, while paging is enabled and
`SetVirtualAddressMap()` has not been called, memory spaces described by the
UEFI memory map are identity mapped. This project does not call
`SetVirtualAddressMap()`. See UEFI Specification 2.11, x64 platform execution
mode requirements (section 2.3.4), and UEFI Specification 2.10A, section 2.3.4.

`paging_resolve_uefi_identity` uses that contract narrowly. It accepts a
physical page-table page only when the complete 4-KiB page is contained in one
well-formed UEFI descriptor of a known RAM-like type:

- Loader code/data, boot-services code/data, runtime-services code/data, or
  conventional memory (types 1–7).
- ACPI Reclaim or ACPI NVS memory (types 9–10).

The descriptor version must be 1, its stride must be valid, and the descriptor
must be page-aligned, nonempty, and non-overflowing. The attribute field must
advertise WB as the only cacheability capability, and EFI read-protect (RP)
must be clear. NV, specific-purpose (SP), CPU-crypto, and ISA-specific
attributes are rejected because this bootstrap resolver does not implement
their semantics. Hot-pluggable memory is rejected because page-table backing
must not disappear dynamically. Write-protected, read-only, execute-protected,
and more-reliable capability bits do not prevent reads and are not rejected.
Reserved, unusable, MMIO, MMIO-port, PAL, persistent, unaccepted, unknown,
non-WB, and read-protected descriptors are also rejected.
The requested identity address must be canonical in the captured 48-bit or
57-bit paging mode.

**The WB attribute is an eligibility filter, not proof of the current cache
configuration.** UEFI defines descriptor attributes as memory-region
capabilities and explicitly notes that they do not necessarily describe the
current settings. This resolver does not derive effective cache type from
active PTE/PAT/MTRR state. It is read-only and does not change caching; it must
not be used as evidence that a mapping is correctly configured for later
writable access. See UEFI Specification 2.11, §7.2, `EFI_MEMORY_DESCRIPTOR`.

This is a fail-closed resolver: if the firmware places the CR3 root or any
intermediate table outside an accepted descriptor, the walk fails and the
kernel leaves the page-access registry empty. It never probes arbitrary
physical addresses and does not treat the memory map as permission to write.

## Startup verification

After validating the boot-information header, startup creates a resolver
cookie containing the boot-information and paging-context pointers. It then
walks the kernel's own `paging_info_record` BSS address through the active
firmware page tables. Startup marks the resolver validated only when the
translation is present, supervisor-only, and maps the address to itself.

This proves that the resolver can access each page-table page required for
that one translation under the inherited UEFI identity-mapping state. It does
not prove that every memory-map page is accessible or authorize writes. The
serial diagnostic reports only this one kernel-BSS translation, not the entire
page-table tree. No page-access mapping is registered by this step.

## Read-only page-table walker

`paging_walk_virtual` uses the resolver callback for every table page. It
supports four-level and five-level paging, 4-KiB leaves, 2-MiB leaves, and
1-GiB leaves when CPUID reports support. It checks canonical linear addresses,
present bits, MAXPHYADDR, NX use against EFER.NXE, huge-page placement and
alignment, and aggregates effective present/write/user/NX permissions.

The walker and resolver do not write CR0/CR3/CR4/EFER, page-table entries, or
TLB state. The resolver does not zero memory. The page-access registry remains
empty and `page_access_zero_owned` is not called.


## Read-only 4-KiB / 2-MiB mapping preflight — Milestones 23 and 30

`paging_plan_map` (also exported as `paging_plan_map_4k` for compatibility)
validates one future 4-KiB or 2-MiB mapping without committing it. The default
is a 4-KiB PTE. `PAGING_MAP_FLAG_LARGE_2M` requests a 2-MiB PDE leaf and requires
2-MiB virtual/physical alignment. Its target validator must verify ownership
and eligibility of the entire 2-MiB physical extent, not just the first 4-KiB
page. The planner records all indices, identifies the first absent parent
level, builds the proposed leaf entry (including PS for 2 MiB), and rejects
existing mappings, nonzero non-present software slots, unsupported huge-page
demotion, reserved bits, and ancestor permissions that would block the request. The output snapshots the root physical address and raw CR3 so a
future commit backend can detect at least some forms of stale plan; the backend
must still revalidate the complete path and allocator generation.

This is a preflight only. It does not allocate or zero intermediate tables,
obtain writable table-page aliases, write any page-table entry, change CR0/CR3/
CR4/EFER, invalidate the TLB, or register writable page-access windows. The
current UEFI resolver is read-only and is not a valid writable-table backend.
See `docs/PAGING_MAP_PREFLIGHT.md` for callback contracts, ABI layouts, and
commit-stage requirements.

## Inactive-root 2-MiB leaf commit — Milestone 30

The full inactive-root commit backend now supports a 2-MiB PDE leaf as well as
4-KiB PTEs. The 2-MiB path uses the existing PD when available and can commit
with zero intermediate-table allocations; when a PD or higher table is
missing, it allocates only the required hierarchy. It validates 2-MiB alignment
and the full target extent through the mandatory target-validator callback.
Existing 4-KiB subtrees are not demoted, and 1-GiB leaves are not split. The
legacy `paging_commit_map_4k_full` symbol remains as an ABI-compatible alias of
`paging_commit_map_full`. The address-space mapping ledger and unmap backend
remain 4-KiB-only and continue to reject the large-page flag.

This still edits only an exclusive, kernel-owned inactive root. It is not
called at startup, does not activate CR3, and performs no TLB operation.

## Remaining limitations

The resolver is based on the identity mappings inherited from the UEFI x64
boot environment before `SetVirtualAddressMap` and a conservative
descriptor/type/attribute filter. The WB attribute is only a capability filter;
it does not prove the effective PAT/MTRR/PTE cache mode. Hot-pluggable and
CPU-crypto-capable memory are excluded pending explicit support. The resolver has not
yet been tested against real firmware or OVMF. It does not analyze SMEP/SMAP
or protection-key policy, and it does not handle memory-encryption address
attributes. It cannot be used to register writable normal-RAM mappings without
further cache-type, ownership, and access-policy validation.

The Python reference tests cover descriptor eligibility/version, map layout,
range containment, cacheability capability filtering, read protection,
canonical address limits, overflow, and 4-KiB/2-MiB mapping preflight and inactive-root commit.
The complete `make check` suite also validates source/ABI structure. These
reference checks do not assemble or execute the NASM implementation.
These checks do not execute NASM. NASM is unavailable in the current workspace,
so assembly and link validation remain outstanding. QEMU/OVMF and physical
hardware boot tests have not been run. Until those tests pass, page zeroing and
page-table modification must remain disabled.

## ABI

`include/paging.inc` defines:

- `PAGING_INFO` (64 bytes): captured paging state, CR3 root, address widths,
  level count, capability flags, and last error.
- `PAGING_RESULT` (32 bytes): translated physical address, leaf size, raw leaf
  entry, and effective permission flags.
- `PAGING_UEFI_RESOLVER_CONTEXT` (16 bytes): validated boot-information and
  paging-context pointers used as the resolver cookie.

`paging_resolve_uefi_identity` takes `RDI=physical page base` and
`RSI=PAGING_UEFI_RESOLVER_CONTEXT *`; it returns the same numeric address as an
identity virtual alias only when descriptor validation succeeds, or zero on
failure. `paging_walk_virtual` retains its prior ABI and accepts the resolver
function plus cookie.


## Controlled inactive-root leaf commit — Milestone 24

`paging_commit_map_4k` is the first operation that writes a page-table entry.
It is deliberately restricted to one empty 4-KiB PT slot in a fully existing,
kernel-owned **inactive** page-table tree. It rejects the live CR3 root, missing
intermediate tables, already-present plans, and nonzero leaf slots. It does
not allocate table pages, unmap, activate CR3, or invalidate the TLB.

The commit path re-runs the read-only planner under a shared non-blocking lock,
compares the complete plan snapshot, verifies the captured active CR0/CR3/CR4/EFER
state, validates ownership/exclusivity of the target root and parent PT page, and obtains a writable alias for the parent
through a trusted callback. The alias is independently walked using the
currently active paging context and must resolve to the exact physical parent
page with effective present, supervisor, writable permissions. The callback
must additionally guarantee normal WB RAM; the walker does not infer effective
PAT/MTRR cache type from UEFI descriptor capabilities.

The caller must have interrupts disabled. All failure-capable checks occur
before one aligned 64-bit PTE store. A failed operation releases the lock and
leaves the tree unchanged. The plan is marked committed after the store. Since
the root is inactive and the parent table is exclusive to it, this operation
does not alter the active address space and does not require `INVLPG`. A future
CR3 activation must implement an explicit PCID/translation-flush policy.

See `docs/PAGING_COMMIT.md` for callback contracts and limits. The backend is
linked but not called during startup. Missing-table allocation, rollback,
unmapping, access-registry registration, address-space activation, and SMP TLB
shootdown remain future work. `tools/test_paging_commit.py` validates a Python
reference model; it does not execute the NASM module. NASM remains unavailable,
so assembly/link validation and all VM/physical boot testing remain outstanding.


## Allocator-RAM direct-map layout — Milestone 28

`direct_map_plan_build` converts the complete usable physical-memory plan into
a bounded high-half direct-map layout, using a four-level or five-level base
that matches the captured paging context. `direct_map_plan_address` validates
a byte interval against the full range ledger and returns its prospective
virtual offset only when the complete interval lies within one allocator-owned
RAM extent. The usable planner now withholds non-WB and specially attributed
conventional ranges so the allocator cannot expose pages omitted from this
normal-RAM layout.

This is **not an installed direct map**. `DIRECT_MAP_FLAG_PLAN_ONLY` remains
set; returned values must not be dereferenced. No PTEs, page-access registrations,
PAT/MTRR settings, CR registers, or TLB entries are changed. The next paging
stage must construct and activate a kernel-owned address space, install every
range with a verified cache policy, and independently verify the completed
mappings before the direct-map offsets or guarded page zeroing can be used. See
`docs/DIRECT_MAP.md`.
