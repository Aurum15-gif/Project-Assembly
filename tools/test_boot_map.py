#!/usr/bin/env python3
"""Reference tests for boot-continuity identity-map planning.

These tests validate policy and range arithmetic only. They do not execute the
NASM planner/installer or prove that any page-table mapping is installed.
"""
from dataclasses import dataclass
import unittest
from pathlib import Path

PAGE = 0x1000
EFI_LOADER_DATA = 2
EFI_ACPI_RECLAIM_MEMORY = 9
EFI_ACPI_MEMORY_NVS = 10
EFI_MEMORY_MAPPED_IO = 11
CACHE_UC = 0

WRITE = 1 << 0
USER = 1 << 1
NX = 1 << 2
LARGE_2M = 1 << 3
PWT = 1 << 4
PCD = 1 << 5
CACHE_MASK = PWT | PCD
ALLOWED = WRITE | NX | CACHE_MASK

OWNER_HEADER = "kernel-header"
OWNER_TEXT = "kernel-text"
OWNER_RODATA = "kernel-rodata"
OWNER_DATA = "kernel-data"
OWNER_LOADER = "loader-data"
OWNER_ACPI = "acpi"
OWNER_FB = "framebuffer"


@dataclass(frozen=True)
class Descriptor:
    kind: int
    base: int
    length: int
    wb: bool = True

    @property
    def end(self):
        return self.base + self.length


@dataclass(frozen=True)
class MapRange:
    base: int
    length: int
    flags: int
    owner: str

    @property
    def end(self):
        return self.base + self.length

    @property
    def pages(self):
        return self.length // PAGE


def page_floor(value):
    return value & -PAGE


def page_ceil(value):
    if value < 0 or value > (1 << 64) - (PAGE - 1):
        raise ValueError("overflow")
    return (value + PAGE - 1) & -PAGE


def contains_descriptor(descriptors, base, length, kind, require_wb=False):
    if base % PAGE or length <= 0 or length % PAGE:
        raise ValueError("unaligned or empty physical range")
    end = base + length
    if end > (1 << 64) or end <= base:
        raise ValueError("physical range overflow")
    found = [d for d in descriptors if d.kind == kind and d.base <= base and d.end >= end]
    if len(found) != 1:
        raise ValueError("descriptor containment failure")
    if require_wb and not found[0].wb:
        raise ValueError("range is not effective write-back")
    return found[0]


def canonical_positive(base, length, physical_bits, virtual_bits):
    end = base + length
    if base < 0 or length <= 0 or end > (1 << 64) or end <= base:
        return False
    if (base >> physical_bits) or ((end - 1) >> physical_bits):
        return False
    # All mapped addresses are identity addresses and must use the low canonical half.
    canonical_limit = 1 << (virtual_bits - 1)
    return base < canonical_limit and end - 1 < canonical_limit


def normalize(ranges):
    ordered = sorted(ranges, key=lambda r: r.base)
    result = []
    for item in ordered:
        if item.base % PAGE or item.length <= 0 or item.length % PAGE:
            raise ValueError("invalid mapping range")
        if item.flags & ~ALLOWED or item.flags & USER or item.flags & LARGE_2M:
            raise ValueError("unsupported permissions")
        if (item.flags & CACHE_MASK) not in (0, CACHE_MASK):
            raise ValueError("partial PAT selector")
        if not result:
            result.append(item)
            continue
        prior = result[-1]
        if item.base < prior.end:
            if item.flags != prior.flags or item.owner != prior.owner:
                raise ValueError("conflicting overlapping mappings")
            result[-1] = MapRange(prior.base, max(prior.end, item.end) - prior.base,
                                  prior.flags, prior.owner)
        elif item.base == prior.end and item.flags == prior.flags and item.owner == prior.owner:
            result[-1] = MapRange(prior.base, prior.length + item.length,
                                  prior.flags, prior.owner)
        else:
            result.append(item)
    return result


def estimate_tables(ranges, levels):
    if levels not in (4, 5):
        raise ValueError("unsupported paging depth")
    shifts = [21, 30, 39] + ([48] if levels == 5 else [])
    total = 0
    for shift in shifts:
        buckets = set()
        for item in ranges:
            if item.length <= 0 or item.base % PAGE:
                raise ValueError("invalid extent")
            first = item.base >> shift
            last = (item.end - 1) >> shift
            buckets.update(range(first, last + 1))
        total += len(buckets)
    return total


def validate_gop_framebuffer_descriptor(descriptors, base, length):
    if base <= 0 or length <= 0 or base % PAGE or length % PAGE:
        raise ValueError("invalid GOP framebuffer extent")
    end = base + length
    if end > (1 << 64) or end <= base:
        raise ValueError("GOP framebuffer overflow")
    overlaps = [d for d in descriptors if d.base < end and base < d.end]
    if not overlaps:
        return True
    containing_mmio = [
        d for d in overlaps
        if d.kind == EFI_MEMORY_MAPPED_IO and d.base <= base and d.end >= end
    ]
    if len(overlaps) == 1 and len(containing_mmio) == 1:
        return False
    raise ValueError("GOP framebuffer conflicts with a UEFI memory descriptor")


def build_plan(*, sections, descriptors, boot_info, memory_map, acpi_ranges,
               framebuffer, pat3, ap_trampoline=None, physical_bits=48,
               virtual_bits=48, levels=4, memory_map_descriptor_size=64,
               memory_map_descriptor_version=1, memory_map_descriptor_count=None,
               inventory_complete=True, identity_validated=True):
    if not inventory_complete or not identity_validated:
        raise ValueError("incomplete boot or paging inventory")
    if (levels, virtual_bits) not in ((4, 48), (5, 57)):
        raise ValueError("paging level/width mismatch")
    if physical_bits < 32 or physical_bits > 52:
        raise ValueError("unsupported physical width")
    if memory_map_descriptor_version != 1 or not 40 <= memory_map_descriptor_size <= 4096:
        raise ValueError("unsupported UEFI descriptor ABI")
    if memory_map[1] <= 0 or memory_map[1] > 0x100000 or memory_map[1] % memory_map_descriptor_size:
        raise ValueError("invalid raw UEFI memory-map buffer length")
    descriptor_count = memory_map[1] // memory_map_descriptor_size
    if memory_map_descriptor_count is not None and descriptor_count != memory_map_descriptor_count:
        raise ValueError("UEFI descriptor count does not match raw map bytes")
    if pat3 != CACHE_UC:
        raise ValueError("PAT index three is not UC")

    out = []
    section_rules = (
        ("header", OWNER_HEADER, NX),
        ("text", OWNER_TEXT, 0),
        ("rodata", OWNER_RODATA, NX),
        ("data_bss", OWNER_DATA, WRITE | NX),
    )
    for key, owner, flags in section_rules:
        start, end = sections[key]
        if end <= start:
            raise ValueError("empty/inverted kernel section")
        base = page_floor(start)
        limit = page_ceil(end)
        contains_descriptor(descriptors, base, limit - base, EFI_LOADER_DATA, True)
        if not canonical_positive(base, limit - base, physical_bits, virtual_bits):
            raise ValueError("kernel section outside canonical physical range")
        out.append(MapRange(base, limit - base, flags, owner))

    boot_info_page = boot_info
    if boot_info_page % PAGE:
        raise ValueError("boot-info allocation must be page aligned")
    contains_descriptor(descriptors, boot_info_page, PAGE, EFI_LOADER_DATA, True)
    out.append(MapRange(boot_info_page, PAGE, NX, OWNER_LOADER))

    map_ptr, map_size = memory_map
    if map_ptr <= 0 or map_size <= 0:
        raise ValueError("empty memory-map buffer")
    map_base = page_floor(map_ptr)
    map_end = page_ceil(map_ptr + map_size)
    contains_descriptor(descriptors, map_base, map_end - map_base, EFI_LOADER_DATA, True)
    out.append(MapRange(map_base, map_end - map_base, NX, OWNER_LOADER))

    if ap_trampoline is not None:
        trampoline_base, trampoline_size = ap_trampoline
        if trampoline_size != PAGE or trampoline_base < PAGE or trampoline_base > 0xFF000:
            raise ValueError("invalid AP trampoline page")
        contains_descriptor(
            descriptors, trampoline_base, trampoline_size, EFI_LOADER_DATA, True
        )
        if not canonical_positive(
            trampoline_base, trampoline_size, physical_bits, virtual_bits
        ):
            raise ValueError("AP trampoline outside canonical physical range")
        # WRITE without NX makes the identity page executable for the AP's
        # real-mode/protected-mode transition and writable for the mailbox.
        out.append(MapRange(trampoline_base, trampoline_size, WRITE, OWNER_LOADER))

    for kind, base, length in acpi_ranges:
        if kind not in (EFI_ACPI_RECLAIM_MEMORY, EFI_ACPI_MEMORY_NVS):
            continue
        contains_descriptor(descriptors, base, length, kind, True)
        if not canonical_positive(base, length, physical_bits, virtual_bits):
            raise ValueError("ACPI range outside canonical physical range")
        out.append(MapRange(base, length, NX, OWNER_ACPI))

    fb_base, fb_size = framebuffer
    if fb_base <= 0 or fb_size <= 0:
        raise ValueError("invalid framebuffer")
    fb_start = page_floor(fb_base)
    fb_end = page_ceil(fb_base + fb_size)
    framebuffer_unlisted = validate_gop_framebuffer_descriptor(
        descriptors, fb_start, fb_end - fb_start
    )
    if not canonical_positive(fb_start, fb_end - fb_start, physical_bits, virtual_bits):
        raise ValueError("framebuffer outside canonical physical range")
    out.append(MapRange(fb_start, fb_end - fb_start,
                        WRITE | NX | PWT | PCD, OWNER_FB))

    result = normalize(out)
    pages = sum(r.pages for r in result)
    total_bytes = sum(r.length for r in result)
    if pages == 0 or pages * PAGE != total_bytes:
        raise ValueError("range accounting mismatch")
    return {
        "ranges": result,
        "pages": pages,
        "bytes": total_bytes,
        "tables": estimate_tables(result, levels),
        "gop_framebuffer_unlisted": framebuffer_unlisted,
        "levels": levels,
        "plan_only": True,
    }


class BootMapFramebufferSourceTests(unittest.TestCase):
    def test_planner_accepts_valid_private_inactive_root_without_uefi_provenance(self):
        source = (Path(__file__).resolve().parents[1] / "kernel/mm/boot_map.asm").read_text()
        planner = source.split("boot_map_plan_build:", 1)[1].split(".plan_four_level:", 1)[0]
        self.assertIn("test eax, PAGING_FLAG_VALID", planner)
        self.assertIn("PAGING_FLAG_UEFI_IDENTITY_VALIDATED", planner)
        self.assertNotIn("cmp eax, (PAGING_FLAG_VALID | PAGING_FLAG_UEFI_IDENTITY_VALIDATED)", planner)
        self.assertIn("PAGING_FLAG_GLOBAL_PAGES", planner)
        self.assertIn("PAGING_FLAG_PAGE_1G", planner)

    def test_nonempty_plan_check_branches_on_nonzero_page_count(self):
        source = (Path(__file__).resolve().parents[1] / "kernel/mm/boot_map.asm").read_text()
        compare = source.index("cmp qword [rbp + BOOT_MAP_PLAN_INFO.total_pages], 0")
        nonzero_branch = source.index("jne .plan_nonempty", compare)
        zero_failure_stage = source.index("mov dword [rel boot_map_plan_failure_stage], 12", nonzero_branch)
        zero_failure_jump = source.index("jmp .plan_plan_error", zero_failure_stage)
        success_label = source.index(".plan_nonempty:", zero_failure_jump)

        self.assertLess(compare, nonzero_branch)
        self.assertLess(nonzero_branch, zero_failure_stage)
        self.assertLess(zero_failure_stage, zero_failure_jump)
        self.assertLess(zero_failure_jump, success_label)
        self.assertNotIn("test qword [rbp + BOOT_MAP_PLAN_INFO.total_pages], 0", source)

    def test_unlisted_gop_exception_requires_zero_descriptor_overlaps(self):
        source = (Path(__file__).resolve().parents[1] / "kernel/mm/boot_map.asm").read_text()
        abi = (Path(__file__).resolve().parents[1] / "include/boot_map.inc").read_text()
        self.assertIn("BOOT_MAP_FLAG_GOP_FB_UNDESCRIBED", abi)
        self.assertIn("cmp dword [rel boot_map_descriptor_diag_overlap_count], 0", source)
        self.assertIn("mov dword [rsp + 36], 1", source)
        self.assertIn("test eax, ~(BOOT_MAP_FLAG_VALID | BOOT_MAP_FLAG_PLAN_ONLY | BOOT_MAP_FLAG_GOP_FB_UNDESCRIBED)", source)


class BootMapPlanContextSourceTests(unittest.TestCase):
    def test_range_capacity_is_zero_extended_before_extent_arithmetic(self):
        source = (Path(__file__).resolve().parents[1] / "kernel/mm/boot_map.asm").read_text()
        planner = source.split("boot_map_plan_build:", 1)[1].split(".plan_input:", 1)[0]

        # BOOT_MAP_CONTEXT.ranges_capacity is a dword immediately followed by
        # flags. A qword load would accidentally include BOOT_MAP_CONTEXT_VALID.
        self.assertIn(
            "mov edx, [rbx + BOOT_MAP_CONTEXT.ranges_capacity]",
            planner,
        )
        self.assertNotIn(
            "mov rdx, [rbx + BOOT_MAP_CONTEXT.ranges_capacity]",
            planner,
        )
        self.assertIn("imul rdx, BOOT_MAP_RANGE_size", planner)


class BootMapInstallerSourceTests(unittest.TestCase):
    def test_caller_policy_is_saved_before_later_validation_can_fail(self):
        source = (Path(__file__).resolve().parents[1] / "kernel/mm/boot_map.asm").read_text()
        installer = source.split("boot_map_install:", 1)[1]
        save_context = installer.index("mov [rsp + BMINST_EDIT_CONTEXT], rax")
        save_validator = installer.index("mov [rsp + BMINST_SAVED_VALIDATOR], rcx")
        save_cookie = installer.index("mov [rsp + BMINST_SAVED_COOKIE], rcx")
        save_owner = installer.index("mov [rsp + BMINST_SAVED_OWNER], ecx")
        validate_commit = installer.index("mov rdx, [rbx + BOOT_MAP_CONTEXT.commit_context]")
        validate_allocator = installer.index("mov rax, [rbx + BOOT_MAP_CONTEXT.table_alloc_context]")
        acquire_lock = installer.index("lock cmpxchg qword [r12], rdx")
        self.assertLess(save_context, save_validator)
        self.assertLess(save_validator, save_cookie)
        self.assertLess(save_cookie, save_owner)
        self.assertLess(save_owner, validate_commit)
        self.assertLess(save_owner, validate_allocator)
        self.assertLess(save_owner, acquire_lock)


class BootMapTests(unittest.TestCase):
    def setUp(self):
        self.descriptors = [
            Descriptor(EFI_LOADER_DATA, 0x9F000, PAGE, True),
            Descriptor(EFI_LOADER_DATA, 0x100000, 0x300000, True),
            Descriptor(EFI_ACPI_RECLAIM_MEMORY, 0x800000, 0x2000, True),
            Descriptor(EFI_ACPI_MEMORY_NVS, 0x802000, 0x2000, True),
            Descriptor(EFI_MEMORY_MAPPED_IO, 0xC0000000, 0x400000, False),
        ]
        self.sections = {
            "header": (0x100000, 0x100020),
            "text": (0x101000, 0x104000),
            "rodata": (0x104000, 0x106000),
            "data_bss": (0x106000, 0x10A000),
        }

    def build(self, **overrides):
        args = dict(
            sections=self.sections,
            descriptors=self.descriptors,
            boot_info=0x302000,
            memory_map=(0x300123, 0x4C0),
            acpi_ranges=[(EFI_ACPI_RECLAIM_MEMORY, 0x800000, 0x2000),
                         (EFI_ACPI_MEMORY_NVS, 0x802000, 0x2000)],
            framebuffer=(0xC0000123, 0x1F00),
            pat3=CACHE_UC,
        )
        args.update(overrides)
        return build_plan(**args)

    def test_basic_boot_plan_contains_all_classes(self):
        plan = self.build()
        owners = {r.owner for r in plan["ranges"]}
        self.assertEqual(owners, {OWNER_HEADER, OWNER_TEXT, OWNER_RODATA,
                                  OWNER_DATA, OWNER_LOADER, OWNER_ACPI, OWNER_FB})
        self.assertTrue(plan["plan_only"])

    def test_kernel_wx_policy_by_section(self):
        ranges = {r.owner: r for r in self.build()["ranges"]}
        self.assertEqual(ranges[OWNER_HEADER].flags, NX)
        self.assertEqual(ranges[OWNER_TEXT].flags, 0)
        self.assertEqual(ranges[OWNER_RODATA].flags, NX)
        self.assertEqual(ranges[OWNER_DATA].flags, WRITE | NX)

    def test_kernel_header_rounds_to_page(self):
        ranges = {r.owner: r for r in self.build()["ranges"]}
        self.assertEqual((ranges[OWNER_HEADER].base, ranges[OWNER_HEADER].length),
                         (0x100000, PAGE))

    def test_bootinfo_maps_readonly_nx(self):
        plan = self.build()
        entry = next(r for r in plan["ranges"] if r.owner == OWNER_LOADER and r.base == 0x302000)
        self.assertEqual(entry.flags, NX)

    def test_memory_map_buffer_is_rounded_outward_readonly_nx(self):
        plan = self.build()
        entry = next(r for r in plan["ranges"] if r.owner == OWNER_LOADER and r.base == 0x300000)
        self.assertEqual((entry.base, entry.length, entry.flags), (0x300000, PAGE, NX))

    def test_ap_trampoline_page_is_identity_mapped_rw_executable(self):
        plan = self.build(ap_trampoline=(0x9F000, PAGE))
        entry = next(
            r for r in plan["ranges"]
            if r.owner == OWNER_LOADER and r.base == 0x9F000
        )
        self.assertEqual((entry.base, entry.length, entry.flags),
                         (0x9F000, PAGE, WRITE))
        self.assertFalse(entry.flags & NX)

    def test_rejects_invalid_ap_trampoline_extent(self):
        for extent in ((0x9F001, PAGE), (0x9F000, 2 * PAGE)):
            with self.subTest(extent=extent), self.assertRaises(ValueError):
                self.build(ap_trampoline=extent)

    def test_acpi_adjacent_ranges_merge_readonly_nx(self):
        plan = self.build()
        acpi = [r for r in plan["ranges"] if r.owner == OWNER_ACPI]
        self.assertEqual(len(acpi), 1)
        self.assertEqual((acpi[0].base, acpi[0].length, acpi[0].flags),
                         (0x800000, 0x4000, NX))

    def test_framebuffer_uses_uc_pat_index_three(self):
        plan = self.build()
        self.assertFalse(plan["gop_framebuffer_unlisted"])
        fb = next(r for r in plan["ranges"] if r.owner == OWNER_FB)
        self.assertEqual((fb.base, fb.length), (0xC0000000, 0x3000))
        self.assertEqual(fb.flags, WRITE | NX | PWT | PCD)

    def test_rejects_non_uc_pat3(self):
        with self.assertRaises(ValueError):
            self.build(pat3=6)

    def test_gop_framebuffer_without_any_descriptor_is_explicitly_accepted(self):
        desc = [d for d in self.descriptors if d.kind != EFI_MEMORY_MAPPED_IO]
        plan = self.build(descriptors=desc)
        self.assertTrue(plan["gop_framebuffer_unlisted"])
        fb = next(r for r in plan["ranges"] if r.owner == OWNER_FB)
        self.assertEqual(fb.flags, WRITE | NX | PWT | PCD)

    def test_rejects_gop_framebuffer_conflicting_with_other_descriptor_type(self):
        desc = [d for d in self.descriptors if d.kind != EFI_MEMORY_MAPPED_IO]
        desc.append(Descriptor(EFI_LOADER_DATA, 0xC0000000, 0x400000, True))
        with self.assertRaises(ValueError):
            self.build(descriptors=desc)

    def test_rejects_partial_mmio_descriptor_for_gop_framebuffer(self):
        desc = [d for d in self.descriptors if d.kind != EFI_MEMORY_MAPPED_IO]
        desc.append(Descriptor(EFI_MEMORY_MAPPED_IO, 0xC0000000, PAGE, False))
        with self.assertRaises(ValueError):
            self.build(descriptors=desc)

    def test_framebuffer_mapping_uses_uc_independent_of_wb_capability(self):
        descriptors_wb = [Descriptor(d.kind, d.base, d.length, True) if d.kind == EFI_MEMORY_MAPPED_IO else d
                          for d in self.descriptors]
        descriptors_non_wb = [Descriptor(d.kind, d.base, d.length, False) if d.kind == EFI_MEMORY_MAPPED_IO else d
                              for d in self.descriptors]
        plan_wb = self.build(descriptors=descriptors_wb)
        plan_non_wb = self.build(descriptors=descriptors_non_wb)
        fb_wb = next(r for r in plan_wb["ranges"] if r.owner == OWNER_FB)
        fb_non_wb = next(r for r in plan_non_wb["ranges"] if r.owner == OWNER_FB)
        self.assertEqual(fb_wb.flags, WRITE | NX | PWT | PCD)
        self.assertEqual(fb_wb, fb_non_wb)

    def test_rejects_kernel_section_outside_loader_data(self):
        desc = [d for d in self.descriptors if d.kind != EFI_LOADER_DATA]
        with self.assertRaises(ValueError):
            self.build(descriptors=desc)

    def test_rejects_boot_info_unaligned(self):
        with self.assertRaises(ValueError):
            self.build(boot_info=0x302001)

    def test_rejects_memory_map_crossing_descriptor(self):
        desc = [Descriptor(EFI_LOADER_DATA, 0x100000, 0x201000, True)] + self.descriptors[1:]
        with self.assertRaises(ValueError):
            self.build(descriptors=desc)

    def test_rejects_acpi_non_wb(self):
        desc = list(self.descriptors)
        desc[1] = Descriptor(EFI_ACPI_RECLAIM_MEMORY, 0x800000, 0x2000, False)
        with self.assertRaises(ValueError):
            self.build(descriptors=desc)

    def test_incomplete_inventory_rejected(self):
        with self.assertRaises(ValueError):
            self.build(inventory_complete=False)

    def test_unvalidated_identity_space_rejected(self):
        with self.assertRaises(ValueError):
            self.build(identity_validated=False)

    def test_rejects_four_level_la57_width_mismatch(self):
        with self.assertRaises(ValueError):
            self.build(levels=4, virtual_bits=57)

    def test_rejects_high_physical_extent_past_width(self):
        sections = dict(self.sections)
        sections["data_bss"] = (1 << 48, (1 << 48) + PAGE)
        with self.assertRaises(ValueError):
            self.build(sections=sections)

    def test_normalizer_merges_same_policy_overlap(self):
        ranges = normalize([
            MapRange(0x1000, 0x3000, NX, OWNER_ACPI),
            MapRange(0x2000, 0x3000, NX, OWNER_ACPI),
        ])
        self.assertEqual(ranges, [MapRange(0x1000, 0x4000, NX, OWNER_ACPI)])

    def test_normalizer_rejects_overlap_permission_conflict(self):
        with self.assertRaises(ValueError):
            normalize([MapRange(0x1000, 0x2000, NX, OWNER_ACPI),
                       MapRange(0x2000, 0x2000, WRITE | NX, OWNER_DATA)])

    def test_normalizer_preserves_holes(self):
        ranges = normalize([MapRange(0x1000, 0x1000, NX, OWNER_ACPI),
                            MapRange(0x3000, 0x1000, NX, OWNER_ACPI)])
        self.assertEqual(len(ranges), 2)

    def test_normalizer_rejects_partial_cache_index(self):
        with self.assertRaises(ValueError):
            normalize([MapRange(0x1000, 0x1000, WRITE | NX | PWT, OWNER_FB)])

    def test_table_budget_includes_five_level_root_tables(self):
        ranges = [MapRange(0, 0x40000000, WRITE | NX, OWNER_DATA)]
        self.assertEqual(estimate_tables(ranges, 5), estimate_tables(ranges, 4) + 1)

    def test_table_budget_counts_distinct_pml4_buckets(self):
        ranges = [MapRange(0, PAGE, NX, OWNER_TEXT),
                  MapRange(1 << 48, PAGE, NX, OWNER_TEXT)]
        self.assertEqual(estimate_tables(ranges, 5) - estimate_tables(ranges, 4), 2)

    def test_plan_page_totals_are_consistent(self):
        plan = self.build()
        self.assertEqual(plan["bytes"], plan["pages"] * PAGE)
        self.assertGreater(plan["tables"], 0)

    def test_different_owner_adjacent_ranges_remain_separate(self):
        ranges = normalize([MapRange(0x1000, PAGE, NX, OWNER_ACPI),
                            MapRange(0x2000, PAGE, NX, OWNER_RODATA)])
        self.assertEqual(len(ranges), 2)

    def test_rejects_invalid_uefi_descriptor_stride(self):
        for stride in (0, 39, 4097):
            with self.subTest(stride=stride), self.assertRaises(ValueError):
                self.build(memory_map_descriptor_size=stride)

    def test_rejects_invalid_uefi_descriptor_version(self):
        with self.assertRaises(ValueError):
            self.build(memory_map_descriptor_version=2)

    def test_rejects_memory_map_size_not_multiple_of_stride(self):
        with self.assertRaises(ValueError):
            self.build(memory_map=(0x300123, 0x4C1))

    def test_rejects_memory_map_descriptor_count_mismatch(self):
        with self.assertRaises(ValueError):
            self.build(memory_map_descriptor_count=20)

    def test_rejects_memory_map_larger_than_boot_buffer(self):
        with self.assertRaises(ValueError):
            self.build(memory_map=(0x300123, 0x100001))

    def test_readonly_boot_records_do_not_enable_writes(self):
        plan = self.build()
        loader = [r for r in plan["ranges"] if r.owner == OWNER_LOADER]
        self.assertTrue(loader)
        self.assertTrue(all((r.flags & WRITE) == 0 for r in loader))


if __name__ == "__main__":
    unittest.main(verbosity=2)
