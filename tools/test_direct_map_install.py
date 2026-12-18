#!/usr/bin/env python3
"""Reference-model tests for inactive direct-map construction.

These tests validate range splitting, page-table budget estimation, and
fail-closed install-state policy. They do not execute the NASM installer.
"""
from dataclasses import dataclass
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
INSTALL_ASM = (ROOT / "kernel/mm/direct_map_install.asm").read_text(encoding="utf-8")
DIRECT_MAP_ASM = (ROOT / "kernel/mm/direct_map.asm").read_text(encoding="utf-8")
MEMORY_INFO_ASM = (ROOT / "include/memory_info.inc").read_text(encoding="utf-8")
DIRECT_MAP_ABI = (ROOT / "include/direct_map.inc").read_text(encoding="utf-8")
INSTALL_ABI = (ROOT / "include/direct_map_install.inc").read_text(encoding="utf-8")
PAGE_ALLOCATOR_ABI = (ROOT / "include/page_allocator.inc").read_text(encoding="utf-8")
PAGE_ALLOCATOR_ASM = (ROOT / "kernel/mm/page_allocator.asm").read_text(encoding="utf-8")

PAGE = 0x1000
LARGE = 0x200000
LARGE_PAGES = LARGE // PAGE

DM4_BASE = 0xFFFF800000000000
DM5_BASE = 0xFF00000000000000
WRITE_NX = 0x5  # PAGING_MAP_FLAG_WRITE | PAGING_MAP_FLAG_NX
WRITE_NX_LARGE = WRITE_NX | 0x8


@dataclass(frozen=True)
class Extent:
    physical_base: int
    page_count: int
    wb_verified: bool = True


@dataclass(frozen=True)
class Plan:
    level_count: int
    virtual_base: int
    leaves_4k: int
    leaves_2m: int
    table_pages: int
    extent_splits: tuple

    @property
    def mapped_pages(self):
        return self.leaves_4k + self.leaves_2m * LARGE_PAGES

    @property
    def mapped_bytes(self):
        return self.mapped_pages * PAGE


def is_canonical(address: int, bits: int) -> bool:
    sign = (address >> (bits - 1)) & 1
    upper = address >> bits
    return upper == ((1 << (64 - bits)) - 1 if sign else 0)


def split_extent(extent: Extent):
    if extent.page_count <= 0 or extent.physical_base < 0:
        raise ValueError("empty or negative extent")
    if extent.physical_base & (PAGE - 1):
        raise ValueError("extent base is not page aligned")
    if not extent.wb_verified:
        raise ValueError("extent lacks an effective-WB proof")
    end = extent.physical_base + extent.page_count * PAGE
    if end > (1 << 52) or end <= extent.physical_base:
        raise ValueError("physical range overflow")

    offset = extent.physical_base & (LARGE - 1)
    prefix = 0 if offset == 0 else (LARGE - offset) // PAGE
    prefix = min(prefix, extent.page_count)
    remainder = extent.page_count - prefix
    interior = remainder // LARGE_PAGES
    suffix = remainder % LARGE_PAGES
    assert prefix + interior * LARGE_PAGES + suffix == extent.page_count
    return prefix, interior, suffix


def _bucket_delta(start: int, end: int, shift: int, previous_last):
    if start & (PAGE - 1) or end <= start or end & (PAGE - 1):
        raise ValueError("invalid aligned interval")
    first = start >> shift
    last = (end - 1) >> shift
    if previous_last is not None:
        first = max(first, previous_last + 1)
    added = max(0, last - first + 1)
    return added, last


def build_plan(extents, level_count: int, physical_bits: int = 52):
    if level_count not in (4, 5):
        raise ValueError("unsupported paging depth")
    if not extents or len(extents) > 1024:
        raise ValueError("empty/oversized direct-map plan")
    if physical_bits < 32 or physical_bits > 52:
        raise ValueError("invalid MAXPHYADDR")
    vbase = DM4_BASE if level_count == 4 else DM5_BASE
    vbits = 48 if level_count == 4 else 57
    ordered = sorted(extents, key=lambda e: e.physical_base)
    if tuple(ordered) != tuple(extents):
        raise ValueError("extents must be sorted")

    leaves4 = leaves2 = 0
    tables_pd = tables_pdpt = tables_pml4 = tables_pt = 0
    prev_phys_end = -1
    prev_pd = prev_pdpt = prev_pml4 = prev_pt = None
    splits = []

    for extent in ordered:
        prefix, interior, suffix = split_extent(extent)
        end_pa = extent.physical_base + extent.page_count * PAGE
        if extent.physical_base < prev_phys_end:
            raise ValueError("overlapping extents")
        if end_pa > (1 << physical_bits):
            raise ValueError("extent exceeds physical address width")
        va_start = vbase + extent.physical_base
        va_end = va_start + extent.page_count * PAGE
        if not is_canonical(va_start, vbits) or not is_canonical(va_end - 1, vbits):
            raise ValueError("direct-map range is noncanonical")

        leaves4 += prefix + suffix
        leaves2 += interior
        n, prev_pd = _bucket_delta(va_start, va_end, 30, prev_pd)
        tables_pd += n
        n, prev_pdpt = _bucket_delta(va_start, va_end, 39, prev_pdpt)
        tables_pdpt += n
        if level_count == 5:
            n, prev_pml4 = _bucket_delta(va_start, va_end, 48, prev_pml4)
            tables_pml4 += n
        if prefix:
            pstart = va_start
            pend = pstart + prefix * PAGE
            n, prev_pt = _bucket_delta(pstart, pend, 21, prev_pt)
            tables_pt += n
        if suffix:
            sstart = va_end - suffix * PAGE
            n, prev_pt = _bucket_delta(sstart, va_end, 21, prev_pt)
            tables_pt += n
        splits.append((prefix, interior, suffix))
        prev_phys_end = end_pa

    table_pages = tables_pd + tables_pdpt + tables_pml4 + tables_pt
    return Plan(level_count, vbase, leaves4, leaves2, table_pages, tuple(splits))


def preflight_budget(plan: Plan, free_pages: int, owner_slots: int):
    if free_pages < plan.table_pages or owner_slots < plan.table_pages:
        raise ValueError("insufficient page-table budget")
    return True


def install_simulation(plan: Plan, fail_at=None, verify_fail_at=None):
    """Model commit sequencing; no actual machine/page-table operations."""
    total = plan.leaves_4k + plan.leaves_2m
    committed = 0
    for index in range(total):
        if fail_at == index:
            return "FAILED" if committed == 0 else "PARTIAL", committed
        committed += 1
        if verify_fail_at == index:
            return "PARTIAL", committed
    return "BUILT_INACTIVE", committed


def iter_leaf_map(extents, level_count: int):
    plan = build_plan(extents, level_count)
    for extent, (prefix, interior, suffix) in zip(extents, plan.extent_splits):
        pa = extent.physical_base
        for _ in range(prefix):
            yield DM4_BASE + pa if level_count == 4 else DM5_BASE + pa, pa, PAGE, WRITE_NX
            pa += PAGE
        for _ in range(interior):
            yield DM4_BASE + pa if level_count == 4 else DM5_BASE + pa, pa, LARGE, WRITE_NX_LARGE
            pa += LARGE
        for _ in range(suffix):
            yield DM4_BASE + pa if level_count == 4 else DM5_BASE + pa, pa, PAGE, WRITE_NX
            pa += PAGE
        assert pa == extent.physical_base + extent.page_count * PAGE


class DirectMapInstallAssemblyContractTests(unittest.TestCase):
    def test_kernel_root_table_resolver_requires_complete_4k_page(self):
        resolver = DIRECT_MAP_ASM.split("direct_map_resolve_table:", 1)[1].split(
            "SECTION .note.GNU-stack", 1
        )[0]
        self.assertIn("mov r11, rdi", resolver)
        self.assertIn("add r11, 4096", resolver)
        self.assertLess(resolver.index("add r11, 4096"), resolver.index("cmp r11, rdx"))
        self.assertIn("jc .dmr_bad", resolver)
        self.assertIn("ja .dmr_bad", resolver)

    def test_installer_imports_memory_usable_abi(self):
        self.assertIn('%include "include/memory_info.inc"', INSTALL_ASM)
        self.assertIn("DIRECT_MAP_MAX_RANGES", INSTALL_ASM)
        self.assertIn("%define DIRECT_MAP_MAX_RANGES          MEMORY_USABLE_MAX_RANGES", DIRECT_MAP_ABI)
        self.assertIn("%define MEMORY_USABLE_MAX_RANGES", MEMORY_INFO_ASM)


    def test_public_installer_abi_is_stable_and_exported(self):
        self.assertIn("DIRECT_MAP_INSTALL_CONTEXT_size != 88", INSTALL_ABI)
        self.assertIn("DIRECT_MAP_INSTALL_INFO_size != 88", INSTALL_ABI)
        self.assertIn("GLOBAL direct_map_install_preflight", INSTALL_ASM)
        self.assertIn("GLOBAL direct_map_install", INSTALL_ASM)
        self.assertIn("GLOBAL direct_map_install_estimate", INSTALL_ASM)

    def test_installer_preflights_before_marking_target_built(self):
        install = INSTALL_ASM.split("direct_map_install:", 1)[1]
        self.assertLess(
            install.index("call direct_map_install_preflight_locked"),
            install.index("DIRECT_MAP_INSTALL_FLAG_BUILDING"),
        )
        self.assertIn("DIRECT_MAP_INSTALL_FLAG_BUILT_INACTIVE", install)
        self.assertIn("DIRECT_MAP_INSTALL_FLAG_PARTIAL", install)
        self.assertIn("DIRECT_MAP_INSTALL_FLAG_FAILED", install)

    def test_leaf_commit_is_followed_by_independent_translation_walk(self):
        leaf = INSTALL_ASM.split("direct_map_install_commit_leaf:", 1)[1]
        self.assertLess(leaf.index("call paging_plan_map_4k"), leaf.index("call paging_commit_map_full"))
        self.assertLess(leaf.index("call paging_commit_map_full"), leaf.index("call paging_walk_virtual"))
        self.assertIn("PAGING_RESULT.physical_address", leaf)
        self.assertIn("PAGING_RESULT.page_size", leaf)
        self.assertIn("PAGING_RESULT.effective_flags", leaf)

    def test_leaf_verification_rejects_user_global_and_non_wb_pat_bits(self):
        leaf = INSTALL_ASM.split("direct_map_install_commit_leaf:", 1)[1]
        self.assertIn("PAGING_RESULT_USER", leaf)
        self.assertIn("(1 << 3) | (1 << 4) | (1 << 8)", leaf)
        self.assertIn("(1 << 12)", leaf)
        self.assertIn("(1 << 7)", leaf)

    def test_installer_never_activates_root_or_invalidates_tlbs(self):
        code = "\n".join(line.split(";", 1)[0] for line in INSTALL_ASM.splitlines())
        self.assertNotRegex(code, r"(?im)^\s*mov\s+cr3\b")
        self.assertNotRegex(code, r"(?im)^\s*invlpg\b")
        self.assertNotRegex(code, r"(?im)^\s*wrmsr\b")

    def test_target_validator_restricts_owner_and_direct_map_window(self):
        validator = INSTALL_ASM.split("direct_map_install_target_validate:", 1)[1].split(
            "; Compute leaf counts", 1
        )[0]
        self.assertIn("DIRECT_MAP_OWNER_RAM", validator)
        self.assertIn("PAGING_MAP_FLAG_WRITE | PAGING_MAP_FLAG_NX", validator)
        self.assertIn("call direct_map_plan_address", validator)
        self.assertIn("DIRECT_MAP_FLAG_PLAN_ONLY", validator)

    def test_preflight_requires_distinct_inactive_root_and_matching_cpu_mode(self):
        preflight = INSTALL_ASM.split("direct_map_install_preflight_impl:", 1)[1]
        self.assertIn("cmp rdx, [r12 + PAGING_INFO.root_physical]", preflight)
        self.assertIn("je .pre_paging", preflight)
        self.assertIn("PAGING_INFO.cr0", preflight)
        self.assertIn("PAGING_INFO.cr4", preflight)
        self.assertIn("PAGING_INFO.efer", preflight)
        self.assertIn("PAGING_INFO.cr3_raw", preflight)
        self.assertIn("PAGING_FLAG_LA57", preflight)

    def test_preflight_requires_interrupts_disabled_and_global_lock(self):
        preflight = INSTALL_ASM.split("direct_map_install_preflight_impl:", 1)[1]
        self.assertIn("pushfq", preflight)
        self.assertIn("test ecx, 0x200", preflight)
        self.assertIn("call paging_global_lock_try_acquire", preflight)
        self.assertIn("call paging_global_lock_is_owned", preflight)
        self.assertIn("DIRECT_MAP_INSTALL_ERROR_IF_ENABLED", preflight)
        self.assertIn("DIRECT_MAP_INSTALL_ERROR_LOCKED", preflight)

    def test_preflight_budgets_free_pages_and_owner_slots_before_build(self):
        preflight = INSTALL_ASM.split("direct_map_install_preflight_impl:", 1)[1]
        self.assertIn("DIRECT_MAP_INSTALL_INFO.estimated_table_pages", preflight)
        self.assertIn("PAGE_ACCESS_MAX_MAPPINGS", preflight)
        self.assertIn("PAGE_ALLOCATOR_MAPPING_SMOKE_DATA_PAGES", preflight)
        self.assertIn("PAGE_ALLOCATOR_INFO.free_pages", preflight)
        self.assertIn("PF_OWNER_SLOTS", preflight)
        self.assertIn("DIRECT_MAP_INSTALL_ERROR_CAPACITY", preflight)

    def test_install_lock_does_not_impersonate_the_global_paging_lock(self):
        wrapper = INSTALL_ASM.split("direct_map_install_preflight_locked:", 1)[1].split(
            "direct_map_install_preflight_impl:", 1
        )[0]
        self.assertIn("xor esi, esi", wrapper)
        self.assertNotIn("mov esi, 1", wrapper)
        release = INSTALL_ASM.split(".pre_return:", 1)[1].split(".pre_input:", 1)[0]
        self.assertIn("mov [rsp + PF_RETURN_STATUS], eax", release)
        self.assertIn("mov eax, [rsp + PF_RETURN_STATUS]", release)

    def test_preflight_rejects_an_undersized_or_dirty_table_journal(self):
        preflight = INSTALL_ASM.split("direct_map_install_preflight_impl:", 1)[1]
        self.assertIn("PAGING_TABLE_ALLOC_CONTEXT.allocate_cookie", preflight)
        self.assertIn("PAGE_ALLOCATOR_TABLE_ALLOC_COOKIE.table_capacity", preflight)
        self.assertIn("PAGE_ALLOCATOR_TABLE_ALLOC_COOKIE.table_count", preflight)
        self.assertIn("PAGE_ALLOCATOR_TABLE_ALLOC_COOKIE.allocator_info", preflight)
        self.assertIn("DIRECT_MAP_INSTALL_INFO.estimated_table_pages", preflight)
        self.assertIn("ja .pre_capacity", preflight)

    def test_preflight_preserves_an_existing_lifo_journal_prefix(self):
        preflight = INSTALL_ASM.split("direct_map_install_preflight_impl:", 1)[1]
        self.assertIn("PAGE_ALLOCATOR_TABLE_ALLOC_COOKIE.table_count", preflight)
        self.assertNotIn(
            "cmp dword [rax + PAGE_ALLOCATOR_TABLE_ALLOC_COOKIE.table_count], 0",
            preflight,
        )
        self.assertIn("mov r9d, [rax + PAGE_ALLOCATOR_TABLE_ALLOC_COOKIE.table_count]", preflight)
        self.assertIn("add r8, r9", preflight)
        self.assertIn("cmp r8, rcx", preflight)
        self.assertIn("PAGE_ACCESS_MAX_MAPPINGS - (1 + PAGE_ALLOCATOR_MAPPING_SMOKE_DATA_PAGES)", preflight)

    def test_successful_install_rebases_and_revalidates_page_access_registry(self):
        refresh = PAGE_ALLOCATOR_ASM.split("page_allocator_mapping_refresh_access:", 1)[1].split(
            "; M173 startup smoke:", 1
        )[0]
        self.assertIn("call page_access_init", refresh)
        self.assertIn("call page_access_register_verified", refresh)
        self.assertIn("PAGE_ACCESS_INFO.allocator_generation", refresh)
        self.assertIn("PAGE_ACCESS_INFO.mapping_count", refresh)
        entry = (ROOT / "kernel/entry.asm").read_text(encoding="utf-8")
        install = entry[entry.index("call address_space_build_inactive"):].split(".memory_map_done:", 1)[0]
        self.assertIn("call address_space_build_inactive", install)
        self.assertIn("call page_allocator_mapping_refresh_access", install)
        self.assertIn("page_allocator_inactive_mapping_data_base", install)
        self.assertIn("PAGE_ALLOCATOR_MAPPING_SMOKE_DATA_PAGES", install)
        self.assertIn("PAGE_ACCESS_INFO.allocator_generation", install)
        self.assertIn("PAGE_ACCESS_INFO.mapping_count", install)
        self.assertIn("BOOT_MAP_INSTALL_INFO.allocator_generation", install)
        self.assertIn("call address_space_build_seal", install)
        self.assertLess(install.index("call address_space_build_inactive"), install.index("call page_allocator_mapping_refresh_access"))
        self.assertLess(install.index("call page_allocator_mapping_refresh_access"), install.index("call address_space_build_seal"))
        self.assertIn("ADDRESS_SPACE_BUILD_FLAG_FAILED", install)

    def test_table_owner_callback_accepts_new_allocator_claims_without_page_access_registration(self):
        allocator = PAGE_ALLOCATOR_ASM.split("page_allocator_validate_table_owner_claim:", 1)[1].split(
            "; Target-owner callback for PAGING_SPACE_CONTEXT.", 1
        )[0]
        self.assertIn("PAGE_ALLOCATOR_INFO.owners_pointer", allocator)
        self.assertIn("PAGE_ALLOCATOR_INFO.owner_count", allocator)
        self.assertIn("PAGE_OWNER_RANGE.owner_id", allocator)
        self.assertIn("PAGE_OWNER_RANGE.flags", allocator)
        self.assertIn("call paging_global_lock_is_owned", allocator)
        self.assertNotIn("page_access_owner_contains", allocator)

    def test_allocator_table_journal_supports_full_builds_without_expanding_smoke_stack(self):
        self.assertIn("%define PAGE_ALLOCATOR_MAPPING_MAX_TABLES PAGE_ALLOCATOR_MAX_OWNERS", PAGE_ALLOCATOR_ABI)
        self.assertIn("%define PAGE_ALLOCATOR_MAPPING_SMOKE_TABLES 4", PAGE_ALLOCATOR_ABI)
        smoke = PAGE_ALLOCATOR_ASM.split("page_allocator_inactive_mapping_smoke:", 1)[1]
        self.assertIn("PAGE_ALLOCATOR_MAPPING_SMOKE_TABLES", smoke)
        self.assertIn("cmp ecx, PAGE_ALLOCATOR_MAPPING_SMOKE_TABLES", smoke)
        self.assertNotIn("cmp ecx, PAGE_ALLOCATOR_MAPPING_MAX_TABLES", smoke)

    def test_preflight_checks_root_ownership_and_allocator_generation(self):
        preflight = INSTALL_ASM.split("direct_map_install_preflight_impl:", 1)[1]
        self.assertIn("PAGING_COMMIT_CONTEXT.table_owner_validator", preflight)
        self.assertIn("PAGE_OWNER_PAGE_TABLE", preflight)
        self.assertIn("DIRECT_MAP_INSTALL_ERROR_OWNER", preflight)
        self.assertIn("DIRECT_MAP_INSTALL_ERROR_STALE", preflight)
        self.assertIn("PAGE_ALLOCATOR_INFO.generation", preflight)


class DirectMapInstallTests(unittest.TestCase):
    def test_aligned_16gib_uses_only_2m_leaves(self):
        extent = Extent(0, (16 * 1024**3) // PAGE)
        plan = build_plan([extent], 4)
        self.assertEqual(plan.leaves_4k, 0)
        self.assertEqual(plan.leaves_2m, 8192)
        self.assertEqual(plan.table_pages, 17)  # 16 PD + 1 PDPT; root pre-exists.
        self.assertEqual(plan.mapped_bytes, 16 * 1024**3)

    def test_five_level_adds_one_pml4_page_for_this_window(self):
        extent = Extent(0, (16 * 1024**3) // PAGE)
        four = build_plan([extent], 4)
        five = build_plan([extent], 5)
        self.assertEqual(five.table_pages, four.table_pages + 1)

    def test_unaligned_16gib_has_only_two_boundary_pt_pages(self):
        extent = Extent(0x100000, (16 * 1024**3) // PAGE)
        plan = build_plan([extent], 4)
        self.assertEqual(plan.extent_splits, ((256, 8191, 256),))
        self.assertEqual(plan.leaves_4k, 512)
        self.assertEqual(plan.leaves_2m, 8191)
        # Two boundary PTs, 17 1-GiB PDs, one PDPT.
        self.assertEqual(plan.table_pages, 20)

    def test_short_unaligned_extent_is_all_4k(self):
        extent = Extent(0x3000, 12)
        plan = build_plan([extent], 4)
        self.assertEqual(plan.extent_splits, ((12, 0, 0),))
        self.assertEqual((plan.leaves_4k, plan.leaves_2m), (12, 0))
        self.assertEqual(plan.table_pages, 3)  # PD, PDPT, PT.

    def test_aligned_small_extent_uses_suffix_pt(self):
        extent = Extent(0x400000, 7)
        plan = build_plan([extent], 4)
        self.assertEqual(plan.extent_splits, ((0, 0, 7),))
        self.assertEqual((plan.leaves_4k, plan.leaves_2m), (7, 0))
        self.assertEqual(plan.table_pages, 3)

    def test_adjacent_fragments_deduplicate_table_buckets(self):
        extents = [Extent(0, 3), Extent(0x3000, 5)]
        plan = build_plan(extents, 4)
        self.assertEqual(plan.leaves_4k, 8)
        self.assertEqual(plan.table_pages, 3)

    def test_two_mib_leaves_crossing_one_gib_boundary_count_two_pd_pages(self):
        extent = Extent((1 << 30) - LARGE, 1024)
        plan = build_plan([extent], 4)
        self.assertEqual(plan.leaves_2m, 2)
        self.assertEqual(plan.table_pages, 3)  # two PDs and one shared PDPT

    def test_five_level_plan_crossing_256tib_counts_two_pml4_pages(self):
        extent = Extent((1 << 48) - LARGE, 1024)
        plan = build_plan([extent], 5, physical_bits=52)
        self.assertEqual(plan.leaves_2m, 2)
        # Two PML4, two PDPT, and two PD pages across the 256-TiB boundary.
        self.assertEqual(plan.table_pages, 6)

    def test_four_level_plan_crossing_512gib_counts_two_pdpt_pages(self):
        extent = Extent((1 << 39) - LARGE, 1024)
        plan = build_plan([extent], 4, physical_bits=52)
        self.assertEqual(plan.leaves_2m, 2)
        # Two PD pages and two PDPT pages; the PML4 root already exists.
        self.assertEqual(plan.table_pages, 4)

    def test_holes_remain_unmapped(self):
        extents = [Extent(0, 512), Extent(0x400000, 512)]
        entries = list(iter_leaf_map(extents, 4))
        self.assertEqual(len(entries), 2)
        self.assertEqual(entries[0][1], 0)
        self.assertEqual(entries[1][1], 0x400000)
        self.assertNotIn(0x200000, [x[1] for x in entries])

    def test_each_leaf_uses_supervisor_writable_nx_and_pat_zero(self):
        for va, pa, size, flags in iter_leaf_map([Extent(0x100000, 1024)], 4):
            self.assertEqual(va, DM4_BASE + pa)
            self.assertEqual(flags & 0x7, WRITE_NX)
            self.assertFalse(flags & 0x2)  # no user mapping
            if size == PAGE:
                self.assertEqual(flags, WRITE_NX)
            else:
                self.assertEqual(flags, WRITE_NX_LARGE)

    def test_unsorted_overlapping_empty_and_non_wb_extents_rejected(self):
        with self.assertRaises(ValueError):
            build_plan([Extent(0x4000, 1), Extent(0, 1)], 4)
        with self.assertRaises(ValueError):
            build_plan([Extent(0, 512), Extent(0x100000, 1)], 4)
        with self.assertRaises(ValueError):
            build_plan([], 4)
        with self.assertRaises(ValueError):
            build_plan([Extent(0, 1, False)], 4)

    def test_physical_width_and_canonical_bounds_rejected(self):
        with self.assertRaises(ValueError):
            build_plan([Extent(1 << 48, 512)], 4, 48)
        with self.assertRaises(ValueError):
            build_plan([Extent((1 << 47) - PAGE, 2)], 4)

    def test_table_budget_requires_free_pages_and_owner_slots(self):
        plan = build_plan([Extent(0, (16 * 1024**3) // PAGE)], 4)
        self.assertTrue(preflight_budget(plan, 17, 17))
        with self.assertRaises(ValueError):
            preflight_budget(plan, 16, 17)
        with self.assertRaises(ValueError):
            preflight_budget(plan, 17, 16)

    def test_first_leaf_failure_is_failed_not_partial(self):
        plan = build_plan([Extent(0, 2 * 512)], 4)
        state, committed = install_simulation(plan, fail_at=0)
        self.assertEqual((state, committed), ("FAILED", 0))

    def test_later_commit_failure_marks_partial_root(self):
        plan = build_plan([Extent(0, 4 * 512)], 4)
        state, committed = install_simulation(plan, fail_at=2)
        self.assertEqual((state, committed), ("PARTIAL", 2))

    def test_post_commit_translation_failure_is_partial(self):
        plan = build_plan([Extent(0, 2 * 512)], 4)
        state, committed = install_simulation(plan, verify_fail_at=0)
        self.assertEqual((state, committed), ("PARTIAL", 1))

    def test_complete_build_stays_inactive(self):
        plan = build_plan([Extent(0, 4 * 512)], 4)
        state, committed = install_simulation(plan)
        self.assertEqual(state, "BUILT_INACTIVE")
        self.assertEqual(committed, plan.leaves_4k + plan.leaves_2m)

    def test_partial_root_is_not_activation_eligible(self):
        plan = build_plan([Extent(0, 3 * 512)], 4)
        state, _ = install_simulation(plan, fail_at=1)
        activation_eligible = state == "BUILT_INACTIVE"
        self.assertFalse(activation_eligible)


if __name__ == "__main__":
    unittest.main(verbosity=2)
