# Boot-continuity identity-map plan

## Purpose

A replacement address space cannot be activated merely because allocator RAM is
mapped. The executing kernel also needs its own code, read-only data, writable
data/BSS (including its stack and page-table metadata), the boot-information
block, the preserved UEFI memory-map buffer, firmware ACPI tables, and the GOP
framebuffer. `boot_map_plan_build` builds a bounded identity-map plan for those
resources. It does not install mappings during startup.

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

## Inactive-root installation

`boot_map_install` is present in the source and build, but requires a completed
allocator-RAM direct-map installation in the same exclusive kernel-owned
inactive root. It then installs the continuity ranges through the full paging
commit backend, re-walks every resulting translation, and checks exact
physical addresses, leaf size, supervisor/write/NX permissions, cache selector,
and Global=0. Any partial failure permanently marks the target root as failed;
it cannot be activated and must be destroyed as a whole.

Startup currently calls only `boot_map_plan_build` and reports whether the
plan is complete. It does not call `boot_map_install`. No target root is
activated, no active firmware page tables are edited, and no CR3 or TLB state is
changed. A later milestone must create a complete target root, attach the
allocator/direct-map and boot-continuity plans, and preserve all kernel runtime
references before any activation attempt.

## Validation limits

`tools/test_boot_map.py` is a Python reference model for W^X section policy,
range rounding, descriptor membership, boot metadata read-only permissions,
ACPI and framebuffer cache policies, overlap normalization, 4-/5-level table
counts, and malformed descriptor metadata. `tools/check_source.py` checks the
ABI layouts, linker alignment, build integration, startup planning, and the
absence of CR3/TLB/cache-state writes.

These checks do not execute NASM. NASM is unavailable in the current
environment, so assembly and linking are not verified. QEMU/OVMF and physical
hardware boot testing are also outstanding. This code must not be enabled on
the target PC until those validations are complete.
