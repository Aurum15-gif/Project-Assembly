#!/usr/bin/env python3
"""Reference tests for one-page inactive address-space unmapping.

This model does not execute NASM. It specifies the unmap transaction's policy:
verify ownership and translations, clear one 4-KiB leaf, prune only empty child
page tables, split the mapping ledger, and retain data-page ownership.
"""
from __future__ import annotations

from dataclasses import dataclass, field
from pathlib import Path
import copy
import unittest

PAGE = 4096
ROOT = Path(__file__).resolve().parents[1]
UNMAP_ASM = (ROOT / "kernel/mm/paging_unmap.asm").read_text(encoding="utf-8")
ENTRIES = 512
WRITE = 1 << 0
USER = 1 << 1
NX = 1 << 2


class UnmapError(RuntimeError):
    pass


@dataclass
class Leaf:
    physical: int
    flags: int
    global_page: bool = False
    page_size: int = PAGE


@dataclass
class Table:
    physical: int
    level: int
    entries: list[object | None] = field(default_factory=lambda: [None] * ENTRIES)
    exclusive: bool = True
    readable: bool = True
    writable_alias: bool = True


@dataclass
class Mapping:
    virtual_base: int
    physical_base: int
    page_count: int
    owner_id: int
    flags: int


@dataclass
class AddressSpace:
    level_count: int = 4
    root_physical: int = 0x1000
    active_root_physical: int = 0x9000
    ever_activated: bool = False
    sealed: bool = False
    interrupts_enabled: bool = False
    lock_available: bool = True
    generation: int = 1
    mapping_capacity: int = 32
    mappings: list[Mapping] = field(default_factory=list)
    target_owner_pages: set[int] = field(default_factory=set)
    owned_table_pages: set[int] = field(default_factory=set)
    released_table_pages: set[int] = field(default_factory=set)
    orphaned_table_pages: set[int] = field(default_factory=set)
    root: Table | None = None
    next_table_physical: int = 0x100000
    data_release_count: int = 0
    reclaimed_count: int = 0
    leaked_count: int = 0
    tlb_invalidations: int = 0
    cr3_changes: int = 0
    fail_read_table: set[int] = field(default_factory=set)
    fail_write_alias: set[int] = field(default_factory=set)
    fail_recheck_write_alias: set[int] = field(default_factory=set)
    fail_release_table: set[int] = field(default_factory=set)

    def __post_init__(self) -> None:
        if self.root is None:
            self.root = Table(self.root_physical, self.level_count)
        self.owned_table_pages.add(self.root.physical)

    @staticmethod
    def indices(va: int, levels: int) -> list[int]:
        return [((va >> (12 + 9 * (levels - 1 - depth))) & 0x1FF)
                for depth in range(levels)]

    def map_page(self, va: int, pa: int, flags: int, *, global_page: bool = False) -> None:
        if va & (PAGE - 1) or pa & (PAGE - 1):
            raise ValueError("unaligned mapping")
        node = self.root
        assert node is not None
        for child_level, index in zip(range(self.level_count - 1, 0, -1),
                                      self.indices(va, self.level_count)[:-1]):
            child = node.entries[index]
            if child is None:
                child = Table(self.next_table_physical, child_level)
                self.next_table_physical += PAGE
                self.owned_table_pages.add(child.physical)
                node.entries[index] = child
            if not isinstance(child, Table):
                raise ValueError("path conflicts with leaf")
            node = child
        leaf_index = self.indices(va, self.level_count)[-1]
        if node.entries[leaf_index] is not None:
            raise ValueError("leaf already mapped")
        node.entries[leaf_index] = Leaf(pa, flags, global_page)
        self.target_owner_pages.add(pa)

    def _path(self, va: int) -> tuple[list[Table], list[int], Leaf]:
        node = self.root
        assert node is not None
        tables = [node]
        indices = self.indices(va, self.level_count)
        for depth, index in enumerate(indices[:-1]):
            child = node.entries[index]
            if not isinstance(child, Table):
                raise UnmapError("missing or huge intermediate table")
            if (not child.exclusive or not child.readable
                    or child.physical not in self.owned_table_pages):
                raise UnmapError("table is not exclusively owned/readable")
            node = child
            tables.append(node)
        leaf = node.entries[indices[-1]]
        if not isinstance(leaf, Leaf):
            raise UnmapError("leaf is not present")
        return tables, indices, leaf

    def unmap_page(self, va: int, owner_id: int) -> None:
        if va & (PAGE - 1) or owner_id <= 0:
            raise UnmapError("input")
        if self.ever_activated or self.sealed:
            raise UnmapError("sealed or previously activated")
        if self.root_physical == self.active_root_physical:
            raise UnmapError("active root")
        if self.interrupts_enabled:
            raise UnmapError("interrupts enabled")
        if not self.lock_available:
            raise UnmapError("lock busy")
        self.lock_available = False
        try:
            if self.generation == (1 << 64) - 1:
                raise UnmapError("generation overflow")
            if not self.mappings or len(self.mappings) > self.mapping_capacity:
                raise UnmapError("ledger invalid")
            previous_end = 0
            for mapping in self.mappings:
                end = mapping.virtual_base + mapping.page_count * PAGE
                if (mapping.page_count <= 0 or mapping.owner_id <= 0
                        or mapping.virtual_base & (PAGE - 1)
                        or mapping.physical_base & (PAGE - 1)
                        or end <= mapping.virtual_base
                        or mapping.virtual_base < previous_end):
                    raise UnmapError("ledger invalid")
                previous_end = end
            found = None
            found_index = -1
            for index, mapping in enumerate(self.mappings):
                end = mapping.virtual_base + mapping.page_count * PAGE
                if mapping.virtual_base <= va < end:
                    found, found_index = mapping, index
                    break
            if found is None or found.owner_id != owner_id:
                raise UnmapError("mapping or owner mismatch")
            offset_pages = (va - found.virtual_base) // PAGE
            pa = found.physical_base + offset_pages * PAGE
            if pa not in self.target_owner_pages:
                raise UnmapError("data page is not owned")
            if offset_pages and offset_pages < found.page_count - 1:
                if len(self.mappings) >= self.mapping_capacity:
                    raise UnmapError("ledger capacity")

            tables, indices, leaf = self._path(va)
            if leaf.page_size != PAGE or leaf.physical != pa:
                raise UnmapError("translation mismatch")
            if leaf.global_page:
                raise UnmapError("global page unsupported")
            if leaf.flags != found.flags:
                raise UnmapError("permission mismatch")
            for table in tables:
                if table.physical in self.fail_read_table:
                    raise UnmapError("read alias failed")
                if not table.exclusive or table.physical not in self.owned_table_pages:
                    raise UnmapError("table owner/exclusivity failed")
                if table.physical in self.fail_write_alias or not table.writable_alias:
                    raise UnmapError("writable alias failed")

            # Precompute a bottom-up prune set. For each child table, every slot
            # except the path link/target leaf must already be zero.
            prune_depths: list[int] = []
            for depth in range(self.level_count - 1, 0, -1):
                table = tables[depth]
                keep_index = indices[depth]
                if all(entry is None for i, entry in enumerate(table.entries)
                       if i != keep_index):
                    prune_depths.append(depth)
                else:
                    break

            # Final callback/state revalidation occurs before the first write.
            if self.ever_activated or self.sealed or self.root_physical == self.active_root_physical:
                raise UnmapError("stale address space")
            if found_index >= len(self.mappings) or self.mappings[found_index] != found:
                raise UnmapError("stale ledger")
            tables2, indices2, leaf2 = self._path(va)
            if tables2 != tables or indices2 != indices or leaf2 != leaf:
                raise UnmapError("stale page tables")
            if any(table.physical in self.fail_recheck_write_alias for table in tables):
                raise UnmapError("writable alias changed during final revalidation")

            # No callbacks or failure paths from this point until the mapping
            # and ledger are consistent. Data ownership remains caller-held.
            leaf_table = tables[-1]
            leaf_table.entries[indices[-1]] = None
            for depth in prune_depths:
                parent = tables[depth - 1]
                parent.entries[indices[depth - 1]] = None

            # Update the mapping ledger for one removed page.
            old = copy.copy(found)
            if old.page_count == 1:
                del self.mappings[found_index]
            elif offset_pages == 0:
                found.virtual_base += PAGE
                found.physical_base += PAGE
                found.page_count -= 1
            elif offset_pages == old.page_count - 1:
                found.page_count -= 1
            else:
                left = Mapping(old.virtual_base, old.physical_base, offset_pages,
                               old.owner_id, old.flags)
                right = Mapping(va + PAGE, pa + PAGE,
                                old.page_count - offset_pages - 1,
                                old.owner_id, old.flags)
                self.mappings[found_index:found_index + 1] = [left, right]
            self.generation += 1

            # Only now release detached intermediate table pages. Failed
            # releases are safe leaks, not a reason to retry the completed unmap.
            for depth in prune_depths:
                table = tables[depth]
                if table.physical in self.fail_release_table:
                    self.leaked_count += 1
                    self.orphaned_table_pages.add(table.physical)
                else:
                    self.reclaimed_count += 1
                    self.owned_table_pages.remove(table.physical)
                    self.released_table_pages.add(table.physical)
            # Deliberately no data-page release, CR3 switch, or TLB operation.
        finally:
            self.lock_available = True


def mapped_space(*, levels: int = 4, pages: int = 1, flags: int = WRITE | NX,
                 va: int = 0x400000, pa: int = 0x800000) -> AddressSpace:
    space = AddressSpace(level_count=levels, mapping_capacity=16)
    for offset in range(pages):
        space.map_page(va + offset * PAGE, pa + offset * PAGE, flags)
    space.mappings = [Mapping(va, pa, pages, 7, flags)]
    return space


class UnmapAssemblyContractTests(unittest.TestCase):
    def test_path_depth_is_zero_extended_before_stack_array_indexing(self):
        self.assertIn("mov r9d, [rsp + UNMAP_LOCAL_DEPTH]", UNMAP_ASM)
        self.assertNotIn("mov r9, [rsp + UNMAP_LOCAL_DEPTH]", UNMAP_ASM)

    def test_writable_alias_accepts_supported_large_active_root_leaves(self):
        block = UNMAP_ASM.split("paging_unmap_verify_writable_alias:", 1)[1].split("paging_space_unmap_page:", 1)[0]
        self.assertIn("cmp rax, PAGE_ALLOCATOR_PAGE_SIZE", block)
        self.assertIn("cmp rax, 0x200000", block)
        self.assertIn("cmp rax, 0x40000000", block)
        self.assertIn("PAGING_RESULT.physical_address", block)
        self.assertIn("PAGING_RESULT_WRITABLE", block)
        self.assertIn("PAGING_RESULT_USER", block)

    def test_read_only_alias_has_a_reserved_frame_slot_and_encodable_mask(self):
        self.assertIn("%define UNMAP_LOCAL_RO_ALIAS    496", UNMAP_ASM)
        self.assertIn("mov [rsp + UNMAP_LOCAL_RO_ALIAS], rax", UNMAP_ASM)
        self.assertIn("and rdx, -4096", UNMAP_ASM)
        self.assertNotIn("and rdx, 0x000FFFFFFFFFF000", UNMAP_ASM)


class PagingUnmapTests(unittest.TestCase):
    def test_single_4level_page_unmaps_and_prunes_entire_child_chain(self):
        space = mapped_space()
        root = space.root
        space.unmap_page(0x400000, 7)
        self.assertEqual(space.mappings, [])
        self.assertEqual(space.generation, 2)
        self.assertEqual(space.reclaimed_count, 3)
        self.assertEqual(space.leaked_count, 0)
        self.assertIs(space.root, root)
        self.assertEqual(space.tlb_invalidations, 0)
        self.assertEqual(space.cr3_changes, 0)
        self.assertIn(0x800000, space.target_owner_pages)

    def test_5level_page_unmap_prunes_four_child_tables(self):
        space = mapped_space(levels=5)
        space.unmap_page(0x400000, 7)
        self.assertEqual(space.reclaimed_count, 4)
        self.assertEqual(space.mappings, [])

    def test_sibling_leaf_keeps_shared_tables_alive(self):
        space = mapped_space(pages=2)
        space.unmap_page(0x400000, 7)
        self.assertEqual(space.reclaimed_count, 0)
        self.assertEqual(space.mappings[0].virtual_base, 0x401000)
        self.assertEqual(space.mappings[0].physical_base, 0x801000)
        self.assertEqual(space.mappings[0].page_count, 1)

    def test_two_page_extent_unmap_sequence_trims_then_reclaims_shared_tables(self):
        space = mapped_space(pages=2)
        root = space.root
        tables, _indices, _leaf = space._path(0x400000)
        child_pages = {table.physical for table in tables[1:]}

        space.unmap_page(0x400000, 7)
        self.assertEqual(space.generation, 2)
        self.assertEqual(space.reclaimed_count, 0)
        self.assertEqual(space.leaked_count, 0)
        self.assertEqual(len(space.mappings), 1)
        self.assertEqual((space.mappings[0].virtual_base,
                          space.mappings[0].physical_base,
                          space.mappings[0].page_count),
                         (0x401000, 0x801000, 1))
        self.assertTrue(child_pages.issubset(space.owned_table_pages))
        with self.assertRaises(UnmapError):
            space._path(0x400000)
        self.assertEqual(space._path(0x401000)[2].physical, 0x801000)

        space.unmap_page(0x401000, 7)
        self.assertEqual(space.generation, 3)
        self.assertEqual(space.mappings, [])
        self.assertEqual(space.reclaimed_count, len(child_pages))
        self.assertEqual(space.leaked_count, 0)
        self.assertTrue(child_pages.issubset(space.released_table_pages))
        self.assertTrue(child_pages.isdisjoint(space.owned_table_pages))
        self.assertIn(0x1000, space.owned_table_pages)
        self.assertIs(space.root, root)
        self.assertEqual(space.target_owner_pages, {0x800000, 0x801000})
        self.assertEqual(space.data_release_count, 0)
        self.assertEqual(space.tlb_invalidations, 0)
        self.assertEqual(space.cr3_changes, 0)

    def test_three_page_middle_split_then_outer_unmaps_and_reclaims(self):
        space = mapped_space(pages=3)
        root = space.root
        tables, _indices, _leaf = space._path(0x400000)
        child_pages = {table.physical for table in tables[1:]}

        space.unmap_page(0x401000, 7)
        self.assertEqual(space.generation, 2)
        self.assertEqual(space.reclaimed_count, 0)
        self.assertEqual(space.leaked_count, 0)
        self.assertEqual([(m.virtual_base, m.physical_base, m.page_count)
                          for m in space.mappings],
                         [(0x400000, 0x800000, 1),
                          (0x402000, 0x802000, 1)])
        self.assertTrue(child_pages.issubset(space.owned_table_pages))
        self.assertEqual(space._path(0x400000)[2].physical, 0x800000)
        with self.assertRaises(UnmapError):
            space._path(0x401000)
        self.assertEqual(space._path(0x402000)[2].physical, 0x802000)

        space.unmap_page(0x400000, 7)
        self.assertEqual(space.generation, 3)
        self.assertEqual([(m.virtual_base, m.physical_base, m.page_count)
                          for m in space.mappings],
                         [(0x402000, 0x802000, 1)])
        self.assertEqual(space.reclaimed_count, 0)
        self.assertTrue(child_pages.issubset(space.owned_table_pages))
        with self.assertRaises(UnmapError):
            space._path(0x400000)
        with self.assertRaises(UnmapError):
            space._path(0x401000)
        self.assertEqual(space._path(0x402000)[2].physical, 0x802000)

        space.unmap_page(0x402000, 7)
        self.assertEqual(space.generation, 4)
        self.assertEqual(space.mappings, [])
        self.assertEqual(space.reclaimed_count, len(child_pages))
        self.assertEqual(space.leaked_count, 0)
        self.assertTrue(child_pages.issubset(space.released_table_pages))
        self.assertTrue(child_pages.isdisjoint(space.owned_table_pages))
        self.assertIn(0x1000, space.owned_table_pages)
        self.assertIs(space.root, root)
        self.assertEqual(space.target_owner_pages, {0x800000, 0x801000, 0x802000})
        self.assertEqual(space.data_release_count, 0)
        self.assertEqual(space.tlb_invalidations, 0)
        self.assertEqual(space.cr3_changes, 0)

    def test_two_disjoint_two_page_ranges_unmap_independently(self):
        space = mapped_space(pages=4)
        root = space.root
        # Move physical pages 2-3 to a second virtual interval at +3/+4 pages,
        # leaving +2 pages unmapped and retaining one shared PT chain.
        for va in (0x402000, 0x403000):
            tables, indices, _leaf = space._path(va)
            del tables[-1].entries[indices[-1]]
        space.map_page(0x403000, 0x802000, WRITE | NX)
        space.map_page(0x404000, 0x803000, WRITE | NX)
        space.mappings = [
            Mapping(0x400000, 0x800000, 2, 7, WRITE | NX),
            Mapping(0x403000, 0x802000, 2, 7, WRITE | NX),
        ]
        tables, _indices, _leaf = space._path(0x400000)
        child_pages = {table.physical for table in tables[1:]}

        space.unmap_page(0x400000, 7)
        self.assertEqual(space.generation, 2)
        self.assertEqual([(m.virtual_base, m.physical_base, m.page_count)
                          for m in space.mappings],
                         [(0x401000, 0x801000, 1), (0x403000, 0x802000, 2)])
        self.assertEqual(space.reclaimed_count, 0)
        self.assertEqual(space._path(0x403000)[2].physical, 0x802000)
        self.assertEqual(space._path(0x404000)[2].physical, 0x803000)
        with self.assertRaises(UnmapError):
            space._path(0x402000)

        space.unmap_page(0x401000, 7)
        self.assertEqual(space.generation, 3)
        self.assertEqual([(m.virtual_base, m.physical_base, m.page_count)
                          for m in space.mappings],
                         [(0x403000, 0x802000, 2)])
        self.assertEqual(space.reclaimed_count, 0)
        self.assertTrue(child_pages.issubset(space.owned_table_pages))

        space.unmap_page(0x403000, 7)
        self.assertEqual(space.generation, 4)
        self.assertEqual([(m.virtual_base, m.physical_base, m.page_count)
                          for m in space.mappings],
                         [(0x404000, 0x803000, 1)])
        self.assertEqual(space.reclaimed_count, 0)
        self.assertEqual(space._path(0x404000)[2].physical, 0x803000)

        space.unmap_page(0x404000, 7)
        self.assertEqual(space.generation, 5)
        self.assertEqual(space.mappings, [])
        self.assertEqual(space.reclaimed_count, len(child_pages))
        self.assertEqual(space.leaked_count, 0)
        self.assertTrue(child_pages.issubset(space.released_table_pages))
        self.assertTrue(child_pages.isdisjoint(space.owned_table_pages))
        self.assertIs(space.root, root)
        self.assertEqual(space.target_owner_pages, {0x800000, 0x801000, 0x802000, 0x803000})
        self.assertEqual(space.data_release_count, 0)
        self.assertEqual(space.tlb_invalidations, 0)
        self.assertEqual(space.cr3_changes, 0)

    def test_prunes_only_leaf_table_when_parent_has_another_child_table(self):
        space = mapped_space()
        # Install a sibling PT at the same PD level, making the PD nonempty
        # after the requested PT is detached.
        root = space.root
        assert root is not None
        idx = space.indices(0x800000, 4)
        node = root
        for depth, key in enumerate(idx[:-1]):
            child = node.entries[key]
            assert isinstance(child, Table)
            node = child
            if depth == 1:
                sibling = Table(space.next_table_physical, 1)
                space.next_table_physical += PAGE
                space.owned_table_pages.add(sibling.physical)
                node.entries[(idx[depth + 1] + 1) & 0x1FF] = sibling
                break
        space.unmap_page(0x400000, 7)
        self.assertEqual(space.reclaimed_count, 1)

    def test_interior_page_splits_mapping_record(self):
        space = mapped_space(pages=3)
        space.unmap_page(0x401000, 7)
        self.assertEqual([(m.virtual_base, m.physical_base, m.page_count)
                          for m in space.mappings],
                         [(0x400000, 0x800000, 1), (0x402000, 0x802000, 1)])

    def test_first_page_trims_mapping_record(self):
        space = mapped_space(pages=3)
        space.unmap_page(0x400000, 7)
        self.assertEqual((space.mappings[0].virtual_base, space.mappings[0].physical_base,
                          space.mappings[0].page_count), (0x401000, 0x801000, 2))

    def test_last_page_trims_mapping_record(self):
        space = mapped_space(pages=3)
        space.unmap_page(0x402000, 7)
        self.assertEqual((space.mappings[0].virtual_base, space.mappings[0].physical_base,
                          space.mappings[0].page_count), (0x400000, 0x800000, 2))

    def test_wrong_owner_is_rejected_without_mutation(self):
        space = mapped_space()
        before = copy.deepcopy(space)
        with self.assertRaises(UnmapError):
            space.unmap_page(0x400000, 8)
        self.assertEqual(space.mappings, before.mappings)
        self.assertEqual(space.root, before.root)
        self.assertEqual(space.generation, before.generation)

    def test_wrong_physical_translation_is_rejected(self):
        space = mapped_space()
        tables, indices, leaf = space._path(0x400000)
        tables[-1].entries[indices[-1]] = Leaf(0x900000, leaf.flags)
        before = copy.deepcopy(space)
        with self.assertRaises(UnmapError):
            space.unmap_page(0x400000, 7)
        self.assertEqual(space.root, before.root)
        self.assertEqual(space.mappings, before.mappings)

    def test_permission_mismatch_is_rejected(self):
        space = mapped_space(flags=WRITE | NX)
        tables, indices, _leaf = space._path(0x400000)
        tables[-1].entries[indices[-1]] = Leaf(0x800000, NX)
        with self.assertRaises(UnmapError):
            space.unmap_page(0x400000, 7)

    def test_global_leaf_is_rejected(self):
        space = mapped_space()
        tables, indices, leaf = space._path(0x400000)
        tables[-1].entries[indices[-1]] = Leaf(leaf.physical, leaf.flags, global_page=True)
        with self.assertRaises(UnmapError):
            space.unmap_page(0x400000, 7)

    def test_huge_intermediate_is_rejected(self):
        space = mapped_space()
        assert space.root is not None
        root_index = space.indices(0x400000, 4)[0]
        space.root.entries[root_index] = Leaf(0x200000, 0x87, page_size=2 * 1024 * 1024)
        with self.assertRaises(UnmapError):
            space.unmap_page(0x400000, 7)

    def test_active_or_previously_activated_space_is_rejected(self):
        for attr, value in (("active_root_physical", 0x1000), ("ever_activated", True)):
            space = mapped_space()
            setattr(space, attr, value)
            with self.assertRaises(UnmapError):
                space.unmap_page(0x400000, 7)

    def test_sealed_space_is_rejected(self):
        space = mapped_space()
        space.sealed = True
        with self.assertRaises(UnmapError):
            space.unmap_page(0x400000, 7)

    def test_interrupts_enabled_and_busy_lock_are_rejected(self):
        for attr in ("interrupts_enabled", "lock_available"):
            space = mapped_space()
            setattr(space, attr, attr == "lock_available")
            if attr == "interrupts_enabled":
                space.interrupts_enabled = True
            else:
                space.lock_available = False
            with self.assertRaises(UnmapError):
                space.unmap_page(0x400000, 7)

    def test_read_or_write_alias_failure_is_rejected_before_pte_change(self):
        for which in ("fail_read_table", "fail_write_alias"):
            space = mapped_space()
            tables, _indices, _leaf = space._path(0x400000)
            getattr(space, which).add(tables[-1].physical)
            before = copy.deepcopy(space)
            with self.assertRaises(UnmapError):
                space.unmap_page(0x400000, 7)
            self.assertEqual(space.root, before.root)
            self.assertEqual(space.mappings, before.mappings)

    def test_writable_alias_revalidation_failure_leaves_tree_and_ledger_unchanged(self):
        space = mapped_space()
        tables, _indices, _leaf = space._path(0x400000)
        space.fail_recheck_write_alias.add(tables[-1].physical)
        before_root = copy.deepcopy(space.root)
        before_mappings = copy.deepcopy(space.mappings)
        with self.assertRaises(UnmapError):
            space.unmap_page(0x400000, 7)
        self.assertEqual(space.root, before_root)
        self.assertEqual(space.mappings, before_mappings)
        self.assertEqual(space.generation, 1)

    def test_root_must_be_recorded_as_owned(self):
        space = mapped_space()
        assert space.root is not None
        space.owned_table_pages.remove(space.root.physical)
        before_root = copy.deepcopy(space.root)
        with self.assertRaises(UnmapError):
            space.unmap_page(0x400000, 7)
        self.assertEqual(space.root, before_root)

    def test_table_not_recorded_as_owned_is_rejected(self):
        space = mapped_space()
        tables, _indices, _leaf = space._path(0x400000)
        space.owned_table_pages.remove(tables[-1].physical)
        before_root = copy.deepcopy(space.root)
        before_mappings = copy.deepcopy(space.mappings)
        with self.assertRaises(UnmapError):
            space.unmap_page(0x400000, 7)
        self.assertEqual(space.root, before_root)
        self.assertEqual(space.mappings, before_mappings)

    def test_nonexclusive_table_is_rejected(self):
        space = mapped_space()
        tables, _indices, _leaf = space._path(0x400000)
        tables[-1].exclusive = False
        with self.assertRaises(UnmapError):
            space.unmap_page(0x400000, 7)

    def test_failed_table_release_is_reported_as_owned_leak(self):
        space = mapped_space()
        tables, _indices, _leaf = space._path(0x400000)
        space.fail_release_table.add(tables[-1].physical)
        space.unmap_page(0x400000, 7)
        self.assertEqual(space.leaked_count, 1)
        self.assertEqual(space.reclaimed_count, 2)
        self.assertEqual(space.mappings, [])
        self.assertIn(tables[-1].physical, space.owned_table_pages)
        self.assertIn(tables[-1].physical, space.orphaned_table_pages)
        self.assertNotIn(tables[-1].physical, space.released_table_pages)

    def test_successfully_pruned_tables_are_released_but_root_is_retained(self):
        space = mapped_space()
        tables, _indices, _leaf = space._path(0x400000)
        detached = {table.physical for table in tables[1:]}
        root_pa = tables[0].physical
        space.unmap_page(0x400000, 7)
        self.assertTrue(detached.issubset(space.released_table_pages))
        self.assertTrue(detached.isdisjoint(space.owned_table_pages))
        self.assertIn(root_pa, space.owned_table_pages)
        self.assertNotIn(root_pa, space.released_table_pages)

    def test_data_page_is_never_released_by_unmap(self):
        space = mapped_space()
        before = set(space.target_owner_pages)
        space.unmap_page(0x400000, 7)
        self.assertEqual(space.target_owner_pages, before)
        self.assertEqual(space.data_release_count, 0)

    def test_ledger_capacity_blocks_interior_split_before_mutation(self):
        space = mapped_space(pages=3)
        space.mapping_capacity = 1
        before_root = copy.deepcopy(space.root)
        before_maps = copy.deepcopy(space.mappings)
        with self.assertRaises(UnmapError):
            space.unmap_page(0x401000, 7)
        self.assertEqual(space.root, before_root)
        self.assertEqual(space.mappings, before_maps)

    def test_generation_overflow_blocks_unmap(self):
        space = mapped_space()
        space.generation = (1 << 64) - 1
        before_root = copy.deepcopy(space.root)
        with self.assertRaises(UnmapError):
            space.unmap_page(0x400000, 7)
        self.assertEqual(space.root, before_root)

    def test_unaligned_virtual_page_is_rejected(self):
        space = mapped_space()
        with self.assertRaises(UnmapError):
            space.unmap_page(0x400001, 7)

    def test_no_tlb_or_cr3_operation_occurs(self):
        space = mapped_space()
        space.unmap_page(0x400000, 7)
        self.assertEqual(space.tlb_invalidations, 0)
        self.assertEqual(space.cr3_changes, 0)


if __name__ == "__main__":
    unittest.main(verbosity=2)
