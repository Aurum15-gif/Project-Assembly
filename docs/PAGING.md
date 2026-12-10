# x86-64 paging inspection, UEFI bootstrap resolver, and map preflight — Milestone 23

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


## Read-only 4-KiB mapping preflight — Milestone 23

`paging_plan_map_4k` validates one future 4-KiB mapping without committing it.
It requires a trusted target-page validator that confirms allocator ownership
and target-page/cache policy, and a trusted read-only table-page resolver. It
walks the current four-/five-level hierarchy, records all indices, identifies
the first absent parent level, builds the proposed leaf PTE, and rejects
existing mappings, nonzero non-present software slots, huge-page paths,
reserved bits, and ancestor permissions that would block the requested
mapping. The output snapshots the root physical address and raw CR3 so a
future commit backend can detect at least some forms of stale plan; the backend
must still revalidate the complete path and allocator generation.

This is a preflight only. It does not allocate or zero intermediate tables,
obtain writable table-page aliases, write any page-table entry, change CR0/CR3/
CR4/EFER, invalidate the TLB, or register writable page-access windows. The
current UEFI resolver is read-only and is not a valid writable-table backend.
See `docs/PAGING_MAP_PREFLIGHT.md` for callback contracts, ABI layouts, and
commit-stage requirements.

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
canonical address limits, overflow, and the read-only 4-KiB mapping preflight.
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
