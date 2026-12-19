#!/usr/bin/env python3
"""Reference and source-contract tests for the global page-table alias guard."""
from __future__ import annotations

from dataclasses import dataclass, field
from pathlib import Path
import unittest

ROOT = Path(__file__).resolve().parents[1]
ABI = (ROOT / "include/paging_alias_guard.inc").read_text(encoding="utf-8")
MAKEFILE = (ROOT / "Makefile").read_text(encoding="utf-8")
SPACE = (ROOT / "kernel/mm/paging_space.asm").read_text(encoding="utf-8")
PAGE_ALLOCATOR = (ROOT / "kernel/mm/page_allocator.asm").read_text(encoding="utf-8")
SMP = (ROOT / "kernel/mm/paging_smp.asm").read_text(encoding="utf-8")

PAGE = 0x1000
U64_MAX = (1 << 64) - 1
ROOT_READY_COMPLETE_SEALED = 0x7
ROOT_VALID = 1
ROOT_ACTIVE = 2
ROOT_INACTIVE = 4
ROOT_FIRMWARE_COVERED = 8
FLAG_NXE = 1 << 1
FLAG_PAGE_1G = 1 << 6
PRESENT = 1
PS = 1 << 7
NX = 1 << 63


class ScanError(ValueError):
    pass


@dataclass
class Root:
    root_pa: int
    tables: dict[int, dict[int, int]]
    active: bool = False
    firmware_covered: bool = False
    level_count: int = 4
    physical_bits: int = 48
    nxe: bool = True
    page_1g: bool = True
    cr4_la57: bool | None = None
    pae_enabled: bool = True
    efer_lma: bool = True
    efer_nxe: bool | None = None
    resolver_ok: bool = True
    owner_ok: bool = True

    def descriptor_flags(self) -> int:
        if self.active:
            return ROOT_VALID | ROOT_ACTIVE | (ROOT_FIRMWARE_COVERED if self.firmware_covered else 0)
        return ROOT_VALID | ROOT_INACTIVE


def _scan_root(
    root: Root, target_base: int, target_end: int, budget: int, *, tolerate_alias: bool = False,
) -> int:
    """Scan every present branch and leaf; return visited table-page count.

    tolerate_alias skips overlaps with the target (still walking the whole
    tree); BEGIN sets it only for the firmware root when MTRRs make the whole
    target UC, because every PAT type then resolves to UC.
    """
    if not root.resolver_ok or not root.owner_ok:
        raise ScanError("root resolver/owner validation failed")
    if root.level_count not in (4, 5) or not (32 <= root.physical_bits <= 52):
        raise ScanError("unsupported root metadata")
    if not root.pae_enabled or not root.efer_lma:
        raise ScanError("long-mode paging controls are inconsistent")
    if root.efer_nxe is not None and root.efer_nxe != root.nxe:
        raise ScanError("EFER.NXE does not match paging metadata")
    if root.cr4_la57 is not None and root.cr4_la57 != (root.level_count == 5):
        raise ScanError("CR4.LA57 does not match root depth")
    if root.root_pa & (PAGE - 1) or root.root_pa >= (1 << root.physical_bits):
        raise ScanError("invalid root physical address")

    address_mask = ((1 << root.physical_bits) - 1) & 0x000FFFFFFFFFF000
    ancestors: list[int] = []
    visits = 0

    def visit(table_pa: int, level: int) -> None:
        nonlocal visits
        if level < 1 or level > root.level_count:
            raise ScanError("invalid paging depth")
        if table_pa & (PAGE - 1) or table_pa + PAGE > (1 << root.physical_bits):
            raise ScanError("invalid table extent")
        if table_pa in ancestors:
            raise ScanError("page-table cycle")
        if not root.owner_ok or not root.resolver_ok:
            raise ScanError("page-table page could not be safely resolved")
        visits += 1
        if visits > budget:
            raise ScanError("scan budget exhausted")
        entries = root.tables.get(table_pa)
        if entries is None:
            raise ScanError("missing table backing")
        ancestors.append(table_pa)
        try:
            for entry in entries.values():
                if not (entry & PRESENT):
                    continue
                if entry & NX and not root.nxe:
                    raise ScanError("NX set while NXE is disabled")
                encoded_pa = entry & 0x000FFFFFFFFFF000
                if encoded_pa & ~address_mask:
                    raise ScanError("reserved physical-address bits")

                is_leaf = level == 1
                if level in (2, 3) and entry & PS:
                    is_leaf = True
                elif level >= 4 and entry & PS:
                    raise ScanError("PS is reserved at this level")

                if is_leaf:
                    if level > 3:
                        raise ScanError("invalid huge leaf level")
                    if level == 3 and not root.page_1g:
                        raise ScanError("1-GiB leaf unsupported")
                    shift = 12 + 9 * (level - 1)
                    size = 1 << shift
                    if level > 1:
                        reserved_alignment = (size - 1) & ~0x1FFF
                        if entry & reserved_alignment:
                            raise ScanError("misaligned huge-page leaf")
                    physical_base = encoded_pa & ~(size - 1)
                    physical_end = physical_base + size
                    if physical_end > (1 << root.physical_bits):
                        raise ScanError("leaf exceeds MAXPHYADDR")
                    if physical_base < target_end and physical_end > target_base:
                        if not tolerate_alias:
                            raise ScanError("physical alias found")
                else:
                    if level == 1:
                        raise ScanError("invalid non-leaf")
                    child = encoded_pa
                    if not child:
                        raise ScanError("zero child table address")
                    visit(child, level - 1)
        finally:
            ancestors.pop()

    visit(root.root_pa, root.level_count)
    return visits


@dataclass
class RootSet:
    roots: list[Root]
    flags: int = ROOT_READY_COMPLETE_SEALED
    generation: int = 1


@dataclass
class AliasGuard:
    busy: bool = False
    held: bool = False
    transaction: tuple[int, int, int, int, int] | None = None
    last_error: str = ""
    total_tables: int = 0

    def begin(
        self,
        root_set: RootSet,
        base: int,
        length: int,
        *,
        cache_token: int = 1,
        context_token: int = 2,
        current_root: int,
        interrupts_enabled: bool = False,
        visit_limit: int = 262144,
        target_mtrr_uc: bool = False,
    ) -> bool:
        if interrupts_enabled or self.busy or self.held:
            self.last_error = "lock or interrupt state"
            return False
        if base <= 0 or length <= 0 or base % PAGE or length % PAGE:
            self.last_error = "interval alignment"
            return False
        end = base + length
        if end > U64_MAX:
            self.last_error = "interval overflow"
            return False
        if root_set.flags != ROOT_READY_COMPLETE_SEALED or root_set.generation <= 0:
            self.last_error = "root set not sealed and complete"
            return False
        if not (1 <= len(root_set.roots) <= 64) or not (1 <= visit_limit <= 262144):
            self.last_error = "root count or scan budget"
            return False
        self.busy = True
        try:
            active = [r for r in root_set.roots if r.active]
            if len(active) != 1 or active[0].root_pa != current_root:
                raise ScanError("active root mismatch")
            if not active[0].firmware_covered:
                raise ScanError("active root omits firmware mappings")
            roots_seen: set[int] = set()
            total = 0
            for root in root_set.roots:
                if root.descriptor_flags() not in (
                    ROOT_VALID | ROOT_ACTIVE | ROOT_FIRMWARE_COVERED,
                    ROOT_VALID | ROOT_INACTIVE,
                ):
                    raise ScanError("invalid root descriptor flags")
                if root.root_pa in roots_seen:
                    raise ScanError("duplicate root")
                roots_seen.add(root.root_pa)
                if root.physical_bits != active[0].physical_bits:
                    raise ScanError("inconsistent MAXPHYADDR")
                firmware_root = root.active and root.firmware_covered
                total += _scan_root(
                    root, base, end, visit_limit,
                    tolerate_alias=firmware_root and target_mtrr_uc,
                )
            self.total_tables = total
            self.held = True
            self.transaction = (base, end, cache_token, context_token, root_set.generation)
            self.last_error = ""
            return True
        except ScanError as exc:
            self.last_error = str(exc)
            return False
        finally:
            self.busy = False

    def end(
        self,
        root_set: RootSet,
        base: int,
        length: int,
        *,
        cache_token: int = 1,
        context_token: int = 2,
    ) -> bool:
        end = base + length
        expected = (base, end, cache_token, context_token, root_set.generation)
        if not self.held or self.transaction != expected:
            self.last_error = "guard transaction mismatch; lock retained"
            return False
        self.held = False
        self.transaction = None
        self.last_error = ""
        return True


def table(entries: dict[int, int] | None = None) -> dict[int, int]:
    return entries or {}


def minimal_root(*, active: bool = True, alias_entry: int | None = None, root_pa: int = 0x1000) -> Root:
    # A 4-level tree with one fully-present path to the PT at each level.
    return Root(
        root_pa=root_pa,
        tables={
            root_pa: table({0: 0x2000 | PRESENT}),
            0x2000: table({0: 0x3000 | PRESENT}),
            0x3000: table({0: 0x4000 | PRESENT}),
            0x4000: table({0: alias_entry} if alias_entry is not None else {}),
        },
        active=active,
        firmware_covered=active,
    )


def manifest_slot_lookup(manifest: tuple[int, ...], physical_page: int) -> int | None:
    """Model the production PA+1, multiply-hash, linear-probe lookup."""
    if physical_page <= 0 or physical_page & (PAGE - 1):
        return None
    slots = [0] * 65536
    for page in manifest:
        if page <= 0 or page & (PAGE - 1):
            raise ValueError("invalid manifest page")
        index = ((page >> 12) * 0x7F4A7C15) & 0xFFFF
        for _ in range(65536):
            if slots[index] == 0:
                slots[index] = page + 1
                break
            if slots[index] == page + 1:
                break
            index = (index + 1) & 0xFFFF
        else:
            raise ValueError("manifest hash full")
    index = ((physical_page >> 12) * 0x7F4A7C15) & 0xFFFF
    for _ in range(65536):
        value = slots[index]
        if value == 0:
            return None
        if value == physical_page + 1:
            return index
        index = (index + 1) & 0xFFFF
    return None


def manifest_table_model(manifest: tuple[int, ...]) -> list[int]:
    slots = [0] * 65536
    for page in manifest:
        if page <= 0 or page & (PAGE - 1):
            raise ValueError("invalid manifest page")
        index = ((page >> 12) * 0x7F4A7C15) & 0xFFFF
        for _ in range(65536):
            if slots[index] == 0:
                slots[index] = page + 1
                break
            if slots[index] == page + 1:
                break
            index = (index + 1) & 0xFFFF
        else:
            raise ValueError("manifest hash full")
    return slots


def _manifest_slot_in_table(slots: list[int], physical_page: int) -> int | None:
    if physical_page <= 0 or physical_page & (PAGE - 1):
        return None
    index = ((physical_page >> 12) * 0x7F4A7C15) & 0xFFFF
    for _ in range(65536):
        value = slots[index]
        if value == 0:
            return None
        if value == physical_page + 1:
            return index
        index = (index + 1) & 0xFFFF
    return None


def validate_manifest_table_model(
    slots: list[int], expected_count: int
) -> int | None:
    if len(slots) != 65536 or not (1 <= expected_count <= 32768):
        return None
    observed = 0
    fingerprint = 0xCBF29CE484222325
    for index, value in enumerate(slots):
        fingerprint ^= index
        fingerprint ^= value
        fingerprint = (fingerprint * 0x100000001B3) & U64_MAX
        if value == 0:
            continue
        physical_page = value - 1
        if physical_page <= 0 or physical_page & (PAGE - 1):
            return None
        if _manifest_slot_in_table(slots, physical_page) != index:
            return None
        observed += 1
        if observed > 32768:
            return None
    if observed != expected_count:
        return None
    return fingerprint


class AliasGuardReferenceTests(unittest.TestCase):

    def test_manifest_lookup_returns_exact_slot_after_linear_probe_collisions(self) -> None:
        # Find a small colliding set to force wrap/probe behavior.
        pages: list[int] = []
        first_slot: int | None = None
        for page in range(1, 200000):
            pa = page * PAGE
            slot = ((pa >> 12) * 0x7F4A7C15) & 0xFFFF
            if first_slot is None:
                first_slot = slot
                pages.append(pa)
            elif slot == first_slot:
                pages.append(pa)
                if len(pages) == 3:
                    break
        self.assertEqual(len(pages), 3)
        manifest = tuple(pages)
        expected = {
            page: ((page >> 12) * 0x7F4A7C15 + offset) & 0xFFFF
            for offset, page in enumerate(manifest)
        }
        for page in manifest:
            self.assertEqual(manifest_slot_lookup(manifest, page), expected[page])
        self.assertIsNone(manifest_slot_lookup(manifest, 0x70000000))

    def test_manifest_integrity_fingerprint_covers_all_slots_and_matches_count(self) -> None:
        manifest = (0x1000, 0x2000, 0x3000)
        slots = manifest_table_model(manifest)
        fingerprint = validate_manifest_table_model(slots, len(manifest))
        self.assertIsNotNone(fingerprint)
        self.assertEqual(fingerprint, validate_manifest_table_model(slots, len(manifest)))
        self.assertIsNone(validate_manifest_table_model(slots, len(manifest) + 1))
        self.assertIsNone(validate_manifest_table_model(slots, 0))

    def test_manifest_integrity_rejects_duplicate_or_malformed_hash_entries(self) -> None:
        slots = manifest_table_model((0x1000, 0x2000))
        occupied = [i for i, value in enumerate(slots) if value]
        duplicate = slots.copy()
        duplicate[(occupied[-1] + 1) & 0xFFFF] = duplicate[occupied[0]]
        self.assertIsNone(validate_manifest_table_model(duplicate, 3))
        malformed = slots.copy()
        malformed[occupied[0]] = 0x1002
        self.assertIsNone(validate_manifest_table_model(malformed, 2))
        zero_page = slots.copy()
        zero_page[occupied[0]] = 1
        self.assertIsNone(validate_manifest_table_model(zero_page, 2))

    def test_manifest_lookup_rejects_unaligned_and_zero_physical_pages(self) -> None:
        manifest = (0x1000, 0x2000)
        self.assertIsNone(manifest_slot_lookup(manifest, 0))
        self.assertIsNone(manifest_slot_lookup(manifest, 0x1001))

    def setUp(self) -> None:
        self.guard = AliasGuard()
        self.root = minimal_root()
        self.roots = RootSet([self.root])

    def test_empty_tree_begin_and_exact_end_succeeds(self) -> None:
        self.assertTrue(self.guard.begin(self.roots, 0xE0000000, 0x200000, current_root=0x1000))
        self.assertTrue(self.guard.held)
        self.assertEqual(self.guard.total_tables, 4)
        self.assertTrue(self.guard.end(self.roots, 0xE0000000, 0x200000))
        self.assertFalse(self.guard.held)

    def test_active_root_must_be_current_and_firmware_covered(self) -> None:
        self.root.firmware_covered = False
        self.assertFalse(self.guard.begin(self.roots, 0xE0000000, PAGE, current_root=0x1000))
        self.assertFalse(self.guard.held)
        self.root.firmware_covered = True
        self.assertFalse(self.guard.begin(self.roots, 0xE0000000, PAGE, current_root=0x9000))

    def test_exactly_one_active_root_is_required(self) -> None:
        second = minimal_root(active=True, root_pa=0x5000)
        self.roots.roots.append(second)
        self.assertFalse(self.guard.begin(self.roots, 0xE0000000, PAGE, current_root=0x1000))

    def test_missing_active_root_is_rejected(self) -> None:
        self.root.active = False
        self.root.firmware_covered = False
        self.assertFalse(self.guard.begin(self.roots, 0xE0000000, PAGE, current_root=0x1000))

    def test_existing_4k_alias_in_active_root_is_rejected(self) -> None:
        self.root.tables[0x4000][7] = 0xE0000000 | PRESENT
        self.assertFalse(self.guard.begin(self.roots, 0xE0000000, PAGE, current_root=0x1000))
        self.assertIn("alias", self.guard.last_error)

    def test_firmware_root_alias_of_mtrr_uc_target_is_tolerated(self) -> None:
        # OVMF identity-maps all low memory, including the xAPIC page.
        self.root.tables[0x4000][7] = 0xE0000000 | PRESENT
        self.assertTrue(self.guard.begin(
            self.roots, 0xE0000000, PAGE, current_root=0x1000, target_mtrr_uc=True,
        ))
        self.assertEqual(self.guard.total_tables, 4)
        self.assertTrue(self.guard.end(self.roots, 0xE0000000, PAGE))

    def test_inactive_root_alias_is_rejected_even_for_mtrr_uc_target(self) -> None:
        inactive = minimal_root(active=False, root_pa=0x5000)
        inactive.tables[0x8000] = table({3: 0xE0000000 | PRESENT})
        inactive.tables[0x7000] = table({0: 0x8000 | PRESENT})
        inactive.tables[0x6000] = table({0: 0x7000 | PRESENT})
        inactive.tables[0x5000] = table({0: 0x6000 | PRESENT})
        self.roots.roots.append(inactive)
        self.assertFalse(self.guard.begin(
            self.roots, 0xE0000000, PAGE, current_root=0x1000, target_mtrr_uc=True,
        ))
        self.assertIn("alias", self.guard.last_error)

    def test_alias_in_any_inactive_root_is_rejected(self) -> None:
        inactive = minimal_root(active=False, root_pa=0x5000)
        inactive.tables[0x8000] = table({3: 0xE0000000 | PRESENT})
        inactive.tables[0x7000] = table({0: 0x8000 | PRESENT})
        inactive.tables[0x6000] = table({0: 0x7000 | PRESENT})
        inactive.tables[0x5000] = table({0: 0x6000 | PRESENT})
        self.roots.roots.append(inactive)
        self.assertFalse(self.guard.begin(self.roots, 0xE0000000, PAGE, current_root=0x1000))

    def test_2m_huge_alias_partial_overlap_is_rejected(self) -> None:
        # Replace the level-2 child with a 2-MiB PDE leaf covering target.
        self.root.tables[0x3000] = table({0: 0xE0000000 | PRESENT | PS})
        self.root.tables.pop(0x4000)
        self.assertFalse(self.guard.begin(self.roots, 0xE0001000, PAGE, current_root=0x1000))

    def test_1g_huge_alias_is_rejected_when_supported(self) -> None:
        self.root.tables[0x2000] = table({0: 0xC0000000 | PRESENT | PS})
        self.root.tables.pop(0x3000)
        self.root.tables.pop(0x4000)
        self.assertFalse(self.guard.begin(self.roots, 0xE0000000, PAGE, current_root=0x1000))

    def test_unsupported_1g_leaf_fails_closed(self) -> None:
        self.root.page_1g = False
        self.root.tables[0x2000] = table({0: 0xC0000000 | PRESENT | PS})
        self.root.tables.pop(0x3000)
        self.root.tables.pop(0x4000)
        self.assertFalse(self.guard.begin(self.roots, 0xE0000000, PAGE, current_root=0x1000))

    def test_adjacent_4k_mapping_is_not_an_alias(self) -> None:
        self.root.tables[0x4000][1] = 0xDFFFF000 | PRESENT
        self.assertTrue(self.guard.begin(self.roots, 0xE0000000, PAGE, current_root=0x1000))

    def test_shared_subtree_reached_by_sibling_entries_is_not_a_cycle(self) -> None:
        # Two virtual prefixes may legitimately share a lower-level table.
        self.root.tables[0x1000] = table({
            0: 0x2000 | PRESENT,
            1: 0x2000 | PRESENT,
        })
        self.assertTrue(self.guard.begin(self.roots, 0xE0000000, PAGE, current_root=0x1000))

    def test_la57_control_bit_must_match_root_depth(self) -> None:
        root = Root(
            root_pa=0x1000,
            tables={0x1000: table({0: 0x2000 | PRESENT}), 0x2000: table()},
            active=True,
            firmware_covered=True,
            level_count=5,
            cr4_la57=False,
        )
        self.assertFalse(AliasGuard().begin(RootSet([root]), 0xE0000000, PAGE, current_root=0x1000))

    def test_pae_and_lma_are_required(self) -> None:
        self.root.pae_enabled = False
        self.assertFalse(self.guard.begin(self.roots, 0xE0000000, PAGE, current_root=0x1000))
        self.root.pae_enabled = True
        self.root.efer_lma = False
        self.assertFalse(self.guard.begin(self.roots, 0xE0000000, PAGE, current_root=0x1000))

    def test_efer_nxe_must_match_paging_metadata(self) -> None:
        self.root.efer_nxe = False
        self.assertFalse(self.guard.begin(self.roots, 0xE0000000, PAGE, current_root=0x1000))
        self.root.efer_nxe = True
        self.assertTrue(self.guard.begin(self.roots, 0xE0000000, PAGE, current_root=0x1000))

    def test_five_level_empty_tree_is_scanned(self) -> None:
        root = Root(
            root_pa=0x1000,
            tables={
                0x1000: table({0: 0x2000 | PRESENT}),
                0x2000: table({0: 0x3000 | PRESENT}),
                0x3000: table({0: 0x4000 | PRESENT}),
                0x4000: table({0: 0x5000 | PRESENT}),
                0x5000: table(),
            },
            active=True,
            firmware_covered=True,
            level_count=5,
        )
        self.assertTrue(AliasGuard().begin(RootSet([root]), 0xE0000000, PAGE, current_root=0x1000))

    def test_page_table_cycle_is_rejected(self) -> None:
        self.root.tables[0x3000][0] = 0x1000 | PRESENT
        self.assertFalse(self.guard.begin(self.roots, 0xE0000000, PAGE, current_root=0x1000))
        self.assertIn("cycle", self.guard.last_error)

    def test_nx_without_nxe_is_rejected(self) -> None:
        self.root.nxe = False
        self.root.tables[0x4000][0] = NX | 0x200000 | PRESENT
        self.assertFalse(self.guard.begin(self.roots, 0xE0000000, PAGE, current_root=0x1000))

    def test_address_bits_above_maxphyaddr_are_rejected(self) -> None:
        self.root.physical_bits = 36
        self.root.tables[0x4000][0] = (1 << 45) | PRESENT
        self.assertFalse(self.guard.begin(self.roots, 0xE0000000, PAGE, current_root=0x1000))

    def test_resolver_or_owner_failure_is_rejected(self) -> None:
        self.root.resolver_ok = False
        self.assertFalse(self.guard.begin(self.roots, 0xE0000000, PAGE, current_root=0x1000))
        self.root.resolver_ok = True
        self.root.owner_ok = False
        self.assertFalse(self.guard.begin(self.roots, 0xE0000000, PAGE, current_root=0x1000))

    def test_scan_budget_exhaustion_fails_closed(self) -> None:
        self.assertFalse(self.guard.begin(self.roots, 0xE0000000, PAGE, current_root=0x1000, visit_limit=3))
        self.assertIn("budget", self.guard.last_error)

    def test_sealed_complete_root_set_required(self) -> None:
        self.roots.flags = ROOT_READY_COMPLETE_SEALED & ~0x2
        self.assertFalse(self.guard.begin(self.roots, 0xE0000000, PAGE, current_root=0x1000))

    def test_duplicate_root_physical_addresses_are_rejected(self) -> None:
        self.roots.roots.append(minimal_root(active=False, root_pa=0x1000))
        self.assertFalse(self.guard.begin(self.roots, 0xE0000000, PAGE, current_root=0x1000))

    def test_interrupts_must_be_disabled(self) -> None:
        self.assertFalse(self.guard.begin(self.roots, 0xE0000000, PAGE, current_root=0x1000, interrupts_enabled=True))
        self.assertFalse(self.guard.busy)

    def test_busy_global_lock_rejects_begin(self) -> None:
        self.guard.busy = True
        self.assertFalse(self.guard.begin(self.roots, 0xE0000000, PAGE, current_root=0x1000))

    def test_invalid_target_interval_rejected(self) -> None:
        self.assertFalse(self.guard.begin(self.roots, 0, PAGE, current_root=0x1000))
        self.assertFalse(self.guard.begin(self.roots, 0xE0000001, PAGE, current_root=0x1000))
        self.assertFalse(self.guard.begin(self.roots, 0xE0000000, 0, current_root=0x1000))
        self.assertFalse(self.guard.begin(self.roots, U64_MAX - 0xFFF, PAGE * 2, current_root=0x1000))

    def test_end_mismatch_retains_lock_fail_closed(self) -> None:
        self.assertTrue(self.guard.begin(self.roots, 0xE0000000, PAGE, current_root=0x1000))
        self.assertFalse(self.guard.end(self.roots, 0xE0001000, PAGE))
        self.assertTrue(self.guard.held)
        self.assertTrue(self.guard.end(self.roots, 0xE0000000, PAGE))

    def test_root_generation_change_prevents_end(self) -> None:
        self.assertTrue(self.guard.begin(self.roots, 0xE0000000, PAGE, current_root=0x1000))
        self.roots.generation += 1
        self.assertFalse(self.guard.end(self.roots, 0xE0000000, PAGE))
        self.assertTrue(self.guard.held)


class AliasGuardSourceContractTests(unittest.TestCase):

    def test_public_abi_and_closed_world_root_flags(self) -> None:
        self.assertIn("struc PAGING_ROOT_SET_INFO", ABI)
        self.assertIn("PAGING_ROOT_SET_FLAGS_REQUIRED", ABI)
        self.assertIn("PAGING_ROOT_FLAG_FIRMWARE_COVERED", ABI)
        self.assertIn("PAGING_ALIAS_GUARD_CONTEXT_size != 40", ABI)

        self.assertIn("lock cmpxchg qword [rel paging_global_mutation_lock]", SMP)
        self.assertIn("PAGING_ALIAS_MANIFEST_MAX_TABLES", ABI)
        self.assertIn("PAGING_ALIAS_MANIFEST_HASH_SLOTS", ABI)
        self.assertIn("PAGING_ALIAS_MANIFEST_MAX_TABLES    32768", ABI)
        self.assertIn("Operation 5 refreshes the manifest", ABI)
        self.assertIn("paging_alias_guard_refresh_locked", ABI)

    def test_verified_ledger_registration_borrows_only_an_exact_guarded_lock(self) -> None:
        self.assertIn("EXTERN paging_global_lock_is_owned", SPACE)
        self.assertIn("EXTERN paging_alias_guard_held_for_range", SPACE)
        register = SPACE.split("paging_space_register_verified:", 1)[1].split(
            "paging_space_unregister_unmapped:", 1
        )[0]
        lock_path = register.split("mov rbx, [r13 + PAGING_SPACE_CONTEXT.serialization_lock]", 1)[1].split(
            "mov rdi, r12", 1
        )[0]
        self.assertIn("call paging_global_lock_try_acquire", lock_path)
        self.assertIn("jnz .register_lock_acquired", lock_path)
        self.assertIn("call paging_global_lock_is_owned", lock_path)
        self.assertIn("cmp eax, 1", lock_path)
        self.assertIn("PAGING_SPACE_MAP_REQUEST.physical_base", lock_path)
        self.assertIn("PAGING_SPACE_MAP_REQUEST.page_count", lock_path)
        self.assertIn("call paging_alias_guard_held_for_range", lock_path)
        self.assertIn("mov qword [rsp + SPACE_LOCAL_LOCK], 0", lock_path)
        self.assertIn(".register_lock_acquired:", lock_path)
        self.assertIn("mov [rsp + SPACE_LOCAL_LOCK], rbx", lock_path)
        unlock = register.split(".unlock:", 1)[1].split(".return:", 1)[0]
        self.assertIn("test rbx, rbx", unlock)
        self.assertIn("call paging_global_lock_release", unlock)
        self.assertIn("If the current BSP already owns the global lock", SPACE)
        self.assertIn("it never releases the caller's lock", SPACE)

    def test_allocator_generation_change_rebuilds_complete_access_registry(self) -> None:
        refresh = PAGE_ALLOCATOR.split("page_allocator_mapping_refresh_access:", 1)[1].split(
            "; M173 startup smoke", 1
        )[0]
        self.assertIn("call page_access_init", refresh)
        self.assertIn("PAGE_ALLOCATOR_ROOT_SMOKE_CONTEXT.target_paging_info", refresh)
        self.assertIn("PAGE_ALLOCATOR_TABLE_ALLOC_COOKIE.table_count", refresh)
        self.assertIn("PAGE_ALLOCATOR_TABLE_ALLOC_COOKIE.table_pages_pointer", refresh)
        self.assertIn("call page_access_register_verified", refresh)
        self.assertIn("cmp [r15 + PAGE_ACCESS_INFO.mapping_count], ecx", refresh)
        self.assertIn("PAGE_ACCESS_INFO.allocator_generation", refresh)

        allocate = PAGE_ALLOCATOR.split("page_allocator_mapping_table_allocate:", 1)[1].split(
            "page_allocator_mapping_table_release:", 1
        )[0]
        release = PAGE_ALLOCATOR.split("page_allocator_mapping_table_release:", 1)[1].split(
            "page_allocator_mapping_refresh_access:", 1
        )[0]
        self.assertIn("mov [rdx + rcx * 8], rax", allocate)
        self.assertIn("inc dword [rbx + PAGE_ALLOCATOR_TABLE_ALLOC_COOKIE.table_count]", allocate)
        self.assertIn("dec ecx", release)
        self.assertIn("cmp [rdx + rcx * 8], rbp", release)
        self.assertIn("mov qword [rdx + rcx * 8], 0", release)

    def test_firmware_group_runs_reference_and_source_contract_suite(self) -> None:
        self.assertIn("python3 tools/test_paging_alias_guard.py", MAKEFILE)
        self.assertIn("tools/test_paging_alias_guard.py", MAKEFILE)



if __name__ == "__main__":
    unittest.main(verbosity=2)
