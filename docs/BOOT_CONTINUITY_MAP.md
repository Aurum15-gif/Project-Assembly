# Boot-continuity identity-map plan

## Purpose

A replacement address space cannot be activated merely because allocator RAM is
mapped. The executing kernel also needs its own code, read-only data, writable
data/BSS (including its stack and page-table metadata), the boot-information
block, the preserved UEFI memory-map buffer, firmware ACPI tables, and the GOP
framebuffer. `boot_map_plan_build` builds a bounded identity-map plan for those
resources. M175 also invokes `boot_map_install` during startup, through the
ordered inactive address-space builder, after the M174 allocator-RAM direct
map has been constructed in the same private inactive root.

## Mapping policy

| Range class | Access | Cache selector |
|---|---|---|
| Kernel header | Read-only, NX | PAT index 0 (WB) |
| Kernel text | Read-only, executable | PAT index 0 (WB) |
| Kernel rodata | Read-only, NX | PAT index 0 (WB) |
| Kernel data and BSS | Writable, NX | PAT index 0 (WB) |
| Boot info | Read-only, NX after early discovery | PAT index 0 (WB) |
| UEFI memory-map buffer | Read-only, NX | PAT index 0 (WB) |
| ACPI Reclaim/NVS ranges | Read-only, NX | PAT index 0 (WB) |
| GOP framebuffer | Writable, NX | PAT index 3 (UC) |

The linker aligns the kernel header, text, rodata, data, and BSS to 4-KiB
boundaries so different W^X policies never share a page. The kernel image
footprint includes BSS. The planner checks that each page-rounded kernel
section is contained in one loader-data descriptor and proves effective WB
caching before assigning PAT index zero.

The boot-information and raw UEFI memory-map regions are mapped read-only
because kernel discovery and updates to those records have completed before
`boot_map_plan_build` runs. The raw UEFI descriptor stride must be between the
UEFI minimum and configured maximum, its version must match the supported
version, the map byte count must be an exact multiple of the stride, and the
raw descriptor count must agree with the typed inventory.

ACPI Reclaim and ACPI NVS descriptors are preserved as read-only/NX WB memory.
The framebuffer must reside in an `EFI_MEMORY_MAPPED_IO` descriptor and PAT
entry 3 must encode UC. The framebuffer is never assigned the normal-RAM WB
selector. Physical holes and all other descriptor classes remain unmapped by
this plan.

## Planning and accounting

The planner validates the boot-info header, complete typed memory inventory,
active paging mode, physical/virtual widths, captured cache policy, linker
section bounds, and all input/output metadata ranges. It page-rounds the
boot-info, memory-map, and framebuffer extents outward, normalizes ranges in
ascending order, merges adjacent or overlapping entries only when owner and
permissions match, and rejects conflicting overlaps.

The result includes range count/capacity, page and byte totals by owner class,
paging depth, and a conservative count of intermediate table pages for 4-KiB
identity leaves. The table count excludes the already-existing root page.

`BOOT_MAP_PLAN_INFO` is 88 bytes. `BOOT_MAP_RANGE` is 24 bytes. ABI layouts are
checked by `tools/check_source.py`.

## Inactive-root installation and startup integration

M175 connects `boot_map_install` to startup through
`address_space_build_inactive`. After M174's allocator-RAM direct map has been
installed and independently verified in the private inactive root, the boot
installer adds these identity mappings to that same root through the full
paging commit backend. It re-walks every resulting translation and checks
exact physical addresses, 4-KiB leaf size, supervisor/write/NX permissions,
cache selector, and Global=0. Kernel sections retain page-separated W^X
permissions; normal RAM uses verified WB/PAT0, while the GOP framebuffer uses
the verified UC/PAT3 selector. Any partial failure marks the candidate root
failed and it must remain inactive and be discarded as a whole.

The address-space builder registers each boot-continuity range in the sorted
per-root `PAGING_SPACE_INFO` lifecycle ledger. The composite target-owner
validator distinguishes allocator-owned M173 data pages from boot-map owner
classes, checking the former against the allocator ledger and the latter
against the immutable planned ranges including full cache flags. Large extents
are split at the ledger API's per-record page limit. The combined table-page
journal and final page-access registry capacity are checked before the
boot-map commit phase can publish leaves.

After every build attempt, startup refreshes the active-root page-access
registry for the inactive root, the four retained M173 smoke data pages, and
all still-owned page-table pages. The registry's final count and allocator
generation are verified. `address_space_build_seal` then checks complete
direct-map and boot-map installer accounting, re-walks every boot-continuity
mapping, and records the sealed build generation. The existing root-inventory
descriptor retains its original table-owner callback throughout ledger
registration.

This is a populated, build-sealed candidate, not an activated root.
Direct-map leaf extents are not represented in the per-root lifecycle ledger,
and the separate `address_space_build_prepare_activation` transition
readiness gate is not called. No CR3 switch, TLB invalidation, AP startup, or
physical-hardware activation occurs. A partial build is never resumed or
activated.

## Validation limits

`tools/test_boot_map.py` is a Python reference model for W^X section policy,
range rounding, descriptor membership, boot metadata read-only permissions,
ACPI and framebuffer cache policies, overlap normalization, 4-/5-level table
counts, and malformed descriptor metadata. `tools/check_source.py` checks the
ABI layouts, linker alignment, build integration, startup planning, and the
absence of CR3/TLB/cache-state writes.

M175 passed GitHub Actions PR run
[#48930577909](https://github.com/Aurum15-gif/Project-Assembly/actions/runs/48930577909)
and push run
[#48930394877](https://github.com/Aurum15-gif/Project-Assembly/actions/runs/48930394877)
on head `ef8588c4b39fb5bf349741074125947d6edabec9`. Both runs passed all 17
native-validation steps, including NASM assembly/link, QEMU/OVMF boot with the
complete inactive address-space build/seal marker, NMI, machine-check, and
double-fault/IST1 delivery. M175 was merged to `main` at
`c53b4a5bf49bb0b4bef2d50f31b8769cd385866b`. This is virtual-machine
validation; physical-hardware qualification and activation remain outstanding.
