#!/usr/bin/env python3
"""Reference and source-contract tests for the global page-table alias guard."""
from __future__ import annotations

from dataclasses import dataclass, field
from pathlib import Path
import unittest

ROOT = Path(__file__).resolve().parents[1]
SOURCE = (ROOT / "kernel/mm/paging_alias_guard.asm").read_text(encoding="utf-8")
ABI = (ROOT / "include/paging_alias_guard.inc").read_text(encoding="utf-8")
BUILD = (ROOT / "build.sh").read_text(encoding="utf-8")
MAKEFILE = (ROOT / "Makefile").read_text(encoding="utf-8")
COMMIT = (ROOT / "kernel/mm/paging_commit.asm").read_text(encoding="utf-8")
FULL_COMMIT = (ROOT / "kernel/mm/paging_commit_full.asm").read_text(encoding="utf-8")
UNMAP = (ROOT / "kernel/mm/paging_unmap.asm").read_text(encoding="utf-8")
SPACE = (ROOT / "kernel/mm/paging_space.asm").read_text(encoding="utf-8")
PAGE_ACCESS = (ROOT / "kernel/mm/page_access.asm").read_text(encoding="utf-8")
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

    def test_source_tolerates_only_firmware_root_mtrr_uc_aliases(self) -> None:
        self.assertIn("call cache_policy_range_is_mtrr_uc", SOURCE)
        setup = SOURCE.split("mov dword [rsp + AG_LOCAL_STATE + AG_STATE_TOLERATE], 0", 1)[1]
        setup = setup.split(".scan_tolerance_ready:", 1)[0]
        self.assertIn(
            "(PAGING_ROOT_FLAG_VALID | PAGING_ROOT_FLAG_ACTIVE | PAGING_ROOT_FLAG_FIRMWARE_COVERED)", setup,
        )
        self.assertIn("cmp dword [r12 + AG_STATE_TOLERATE], 1", SOURCE)

    def test_source_reads_root_count_as_dword(self) -> None:
        # AG_LOCAL_INDEX is the next dword; a qword load made every root after
        # index 0 appear to overlap the descriptor array.
        self.assertNotIn("mov rsi, [rsp + AG_LOCAL_COUNT]", SOURCE)
        self.assertIn("mov esi, [rsp + AG_LOCAL_COUNT]", SOURCE)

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

    def test_manifest_integrity_validator_scans_all_slots_and_checks_each_hash_probe(self) -> None:
        self.assertIn("GLOBAL paging_alias_manifest_validate", SOURCE)
        block = SOURCE[SOURCE.index("paging_alias_manifest_validate:") : SOURCE.index("SECTION .bss")]
        self.assertIn("PAGING_ALIAS_MANIFEST_HASH_SLOTS", block)
        self.assertIn("PAGING_ALIAS_MANIFEST_MAX_TABLES", block)
        self.assertIn("call paging_alias_manifest_find", block)
        self.assertIn("cmp edx, r12d", block)
        self.assertIn("cmp ebx, r14d", block)
        self.assertIn("0xCBF29CE484222325", block)
        self.assertIn("0x100000001B3", block)

    def test_manifest_generation_is_invalidated_and_published_before_ready(self) -> None:
        self.assertIn("GLOBAL paging_alias_manifest_generation", SOURCE)
        self.assertIn("paging_alias_manifest_generation:\n    resq 1", SOURCE)
        invalidate = SOURCE[SOURCE.index(".begin_common:") : SOURCE.index(".begin_manifest_invalidate_done:")]
        self.assertIn("mov qword [rel paging_alias_manifest_generation], 0", invalidate)
        reset = SOURCE[SOURCE.index(".root_header_cache_disjoint:") : SOURCE.index(".manifest_reset_done:")]
        self.assertIn("mov qword [rel paging_alias_manifest_generation], 0", reset)
        publish = SOURCE[SOURCE.index(".inventory_validation_success:") : SOURCE.index(".scan_failed:")]
        self.assertLess(
            publish.index("mov [rel paging_alias_manifest_generation], rdx"),
            publish.index("mov dword [rel paging_alias_manifest_ready], 1"),
        )
        self.assertIn("PAGING_ROOT_SET_INFO.generation", publish)
        lookup = SOURCE[SOURCE.index("paging_alias_manifest_find:") : SOURCE.index("SECTION .bss")]
        self.assertIn("cmp qword [rel paging_alias_manifest_generation], 0", lookup)

    def test_manifest_lookup_is_exported_and_requires_published_bounded_state(self) -> None:
        self.assertIn("GLOBAL paging_alias_manifest_find", SOURCE)
        block = SOURCE[SOURCE.index("paging_alias_manifest_find:") : SOURCE.index("SECTION .bss")]
        self.assertIn("paging_alias_manifest_ready], 1", block)
        self.assertIn("PAGING_ALIAS_MANIFEST_MAX_TABLES", block)
        self.assertIn("0x7F4A7C15", block)
        self.assertIn("PAGING_ALIAS_MANIFEST_HASH_SLOTS - 1", block)
        self.assertIn("lea rbx, [r12 + 1]", block)
        self.assertIn("mov edx, eax", block)
        self.assertIn("mov eax, 1", block)
        self.assertIn("xor edx, edx", block)

    def test_end_callback_and_end_value_use_distinct_symbols(self) -> None:
        self.assertIn("paging_alias_guard_end:", SOURCE)
        self.assertIn("paging_alias_guard_end_value: resq 1", SOURCE)
        self.assertNotIn("[rel paging_alias_guard_end]", SOURCE)

    def test_physical_address_masks_avoid_oversized_immediates(self) -> None:
        self.assertIn("and rdx, -4096", SOURCE)
        self.assertIn("mov r11, 0x000FFFFFFFFFF000", SOURCE)
        self.assertNotIn("and rax, 0x000FFFFFFFFFF000", SOURCE)
        self.assertNotIn("and rdx, 0x000FFFFFFFFFF000", SOURCE)

    def test_public_abi_and_closed_world_root_flags(self) -> None:
        self.assertIn("struc PAGING_ROOT_SET_INFO", ABI)
        self.assertIn("PAGING_ROOT_SET_FLAGS_REQUIRED", ABI)
        self.assertIn("PAGING_ROOT_FLAG_FIRMWARE_COVERED", ABI)
        self.assertIn("PAGING_ALIAS_GUARD_CONTEXT_size != 40", ABI)

    def test_guard_scans_every_root_and_all_leaf_sizes(self) -> None:
        self.assertIn("paging_alias_scan_table", SOURCE)
        self.assertIn("call paging_alias_scan_table", SOURCE)
        self.assertIn("cmp dword [r12 + PAGING_INFO.level_count], 5", SOURCE)
        self.assertIn("PAGING_FLAG_PAGE_1G", SOURCE)
        self.assertIn("AG_STATE_BASE", SOURCE)
        self.assertIn("AG_STATE_END", SOURCE)
        self.assertIn("scan_ancestor_loop", SOURCE)
        self.assertIn("PAGING_ALIAS_GUARD_MAX_TABLES", SOURCE)

    def test_callback_holds_one_global_lock_across_begin_end(self) -> None:
        self.assertIn("cmp rdi, 2", SOURCE)
        self.assertIn("cmp rdi, 1", SOURCE)
        self.assertIn("GLOBAL paging_global_mutation_lock", SOURCE)
        self.assertIn("EXTERN paging_global_lock_try_acquire", SOURCE)
        self.assertIn("EXTERN paging_global_lock_release", SOURCE)
        self.assertIn("call paging_global_lock_try_acquire", SOURCE)
        self.assertIn("call paging_global_lock_release", SOURCE)
        self.assertIn("lock cmpxchg qword [rel paging_global_mutation_lock]", SMP)
        self.assertIn("paging_alias_guard_active", SOURCE)
        self.assertIn("paging_alias_guard_end", SOURCE)

    def test_begin_returns_exact_success_value_and_rechecks_root_generation(self) -> None:
        self.assertIn("mov eax, 1                    ; callback success is exactly one", SOURCE)
        self.assertIn("AG_LOCAL_ROOT_GEN", SOURCE)
        self.assertIn("cmp rdx, [rsp + AG_LOCAL_ROOT_GEN]", SOURCE)
        self.assertIn("paging_alias_guard_roots_pointer", SOURCE)
        self.assertIn("paging_alias_guard_root_count", SOURCE)
        self.assertIn("paging_alias_guard_root_capacity", SOURCE)

    def test_root_format_is_checked_against_live_long_mode_controls(self) -> None:
        self.assertIn("PAGING_INFO.cr4], 12", SOURCE)
        self.assertIn("PAGING_INFO.cr4], 5", SOURCE)
        self.assertIn("PAGING_INFO.efer], 10", SOURCE)
        self.assertIn("PAGING_INFO.efer], 11", SOURCE)

    def test_callback_reports_distinct_owner_and_resolver_failures(self) -> None:
        self.assertIn("mov dword [rsp + AG_LOCAL_STATUS], PAGING_ALIAS_ERROR_OWNER", SOURCE)
        self.assertIn("mov dword [rsp + AG_LOCAL_STATUS], PAGING_ALIAS_ERROR_RESOLVER", SOURCE)
        self.assertIn("mov eax, 4\n    jmp .scan_return", SOURCE)
        self.assertIn("mov eax, 5\n    jmp .scan_return", SOURCE)

    def test_cycle_detection_checks_only_ancestors_not_stale_siblings(self) -> None:
        self.assertIn("mov ecx, r14d\n    inc ecx\n.scan_ancestor_loop", SOURCE)

    def test_every_hardware_mapping_writer_uses_the_global_lock(self) -> None:
        for source in (COMMIT, FULL_COMMIT, UNMAP):
            self.assertIn("EXTERN paging_global_mutation_lock", source)
            self.assertIn("lea rax, [rel paging_global_mutation_lock]", source)
            self.assertIn("cmp r", source)

    def test_new_module_is_linked_into_both_kernel_outputs(self) -> None:
        obj = '"$BUILD/obj/kernel-paging-alias-guard.o"'
        self.assertIn('"$ROOT/kernel/mm/paging_alias_guard.asm"', BUILD)
        self.assertIn(obj, BUILD)
        self.assertEqual(BUILD.count(obj), 3)  # assemble once, link into both kernels

    def test_initial_inventory_scan_publishes_bounded_deduplicated_manifest(self) -> None:
        self.assertIn("PAGING_ALIAS_MANIFEST_MAX_TABLES", ABI)
        self.assertIn("PAGING_ALIAS_MANIFEST_HASH_SLOTS", ABI)
        self.assertIn("PAGING_ALIAS_MANIFEST_MAX_TABLES    32768", ABI)
        self.assertNotIn("paging_alias_manifest_pages", SOURCE)
        self.assertIn("GLOBAL paging_alias_manifest_hash", SOURCE)
        self.assertIn("paging_alias_manifest_add", SOURCE)
        self.assertIn("AG_STATE_MANIFEST", SOURCE)
        self.assertIn("rep stosq", SOURCE)
        self.assertIn(".begin_manifest_invalidate_done:", SOURCE)
        self.assertIn("mov dword [rel paging_alias_manifest_ready], 1", SOURCE)
        self.assertIn("PAGING_ALIAS_ERROR_MANIFEST", SOURCE)
    def test_locked_manifest_refresh_borrows_exact_active_guard_and_keeps_lock(self) -> None:
        self.assertIn("GLOBAL paging_alias_guard_refresh_locked", SOURCE)
        self.assertIn("paging_alias_guard_refresh_locked:\npaging_alias_guard_callback:", SOURCE)
        self.assertIn("cmp rdi, 5\n    je .begin_refresh_locked", SOURCE)
        refresh_input = SOURCE.split(".begin_refresh_locked:", 1)[1].split(".begin_common:", 1)[0]
        self.assertIn("test rsi, rsi", refresh_input)
        self.assertIn("test rdx, rdx", refresh_input)
        lock_gate = SOURCE.split("; The guard is non-blocking", 1)[1].split(".guard_state_valid:", 1)[0]
        self.assertIn("cmp dword [rsp + AG_LOCAL_MODE], 3", lock_gate)
        self.assertIn("call paging_global_lock_is_owned", lock_gate)
        self.assertIn("je .begin_borrowed_lock", lock_gate)
        self.assertIn("call paging_alias_guard_held_for_range", lock_gate)
        for token in (
            "paging_alias_guard_cache",
            "paging_alias_guard_context",
            "paging_alias_guard_root_set",
            "paging_alias_guard_generation",
            "paging_alias_guard_roots_pointer",
            "paging_alias_guard_root_count",
            "paging_alias_guard_root_capacity",
        ):
            self.assertIn(token, lock_gate)
        refresh_success = SOURCE.split(".manifest_refresh_success:", 1)[1].split(
            ".manifest_verify_fail:", 1
        )[0]
        self.assertIn("PAGING_ROOT_SET_FLAGS_REQUIRED", refresh_success)
        self.assertIn("call paging_alias_manifest_validate", refresh_success)
        self.assertIn("cmp eax, 1", refresh_success)
        self.assertLess(
            refresh_success.index("mov [rel paging_alias_manifest_generation], rdx"),
            refresh_success.index("call paging_alias_manifest_validate"),
        )
        self.assertLess(
            refresh_success.index("call paging_alias_manifest_validate"),
            refresh_success.index("mov dword [rel paging_alias_manifest_ready], 1"),
        )
        self.assertIn(".manifest_refresh_invalid:", SOURCE)
        self.assertIn("mov qword [rel paging_alias_manifest_generation], 0", SOURCE)
        find = SOURCE.split("paging_alias_manifest_find:", 1)[1].split(".manifest_find_state_ready:", 1)[0]
        self.assertIn("sub rsp, 8", find)
        self.assertIn("call paging_global_lock_is_owned", find)
        validate = SOURCE.split("paging_alias_manifest_validate:", 1)[1].split(".manifest_validate_state_ready:", 1)[0]
        self.assertIn("call paging_global_lock_is_owned", validate)
        self.assertNotIn("call paging_global_lock_release", refresh_success)
        self.assertIn("mov eax, 1", refresh_success)
        self.assertIn("refresh scans rebuild, not verify, the manifest", SOURCE)
        invalidate = SOURCE.split(".begin_common:", 1)[1].split(".begin_manifest_invalidate_done:", 1)[0]
        self.assertIn("cmp dword [rsp + AG_LOCAL_MODE], 3", invalidate)
        self.assertIn("mov dword [rel paging_alias_manifest_ready], 0", invalidate)
        self.assertIn("mov qword [rel paging_alias_manifest_generation], 0", invalidate)
        self.assertIn("Operation 5 refreshes the manifest", ABI)
        self.assertIn("paging_alias_guard_refresh_locked", ABI)

    def test_guarded_full_commit_borrows_only_exact_guard_and_retains_lock_on_success(self) -> None:
        self.assertIn("GLOBAL paging_commit_map_4k_guarded", FULL_COMMIT)
        wrapper = FULL_COMMIT.split("paging_commit_map_4k_guarded:", 1)[1].split(
            "\npaging_commit_map_full:", 1
        )[0]
        self.assertIn("(PAGING_PLAN_FLAG_VALID | PAGING_PLAN_FLAG_MISSING)", wrapper)
        self.assertIn("PAGING_MAP_FLAG_LARGE_2M", wrapper)
        self.assertIn("call paging_alias_guard_held_for_range", wrapper)
        self.assertIn("PAGING_EDIT_PLAN.physical_address", wrapper)
        self.assertIn("mov esi, 4096", wrapper)
        self.assertIn("PAGING_ERROR_COMMIT_LOCKED", wrapper)
        lock_path = FULL_COMMIT.split("; Acquire the shared writer lock", 1)[1].split(
            "; Regenerate and compare", 1
        )[0]
        self.assertIn("call paging_global_lock_try_acquire", lock_path)
        self.assertIn("call paging_global_lock_is_owned", lock_path)
        self.assertIn("call paging_alias_guard_held_for_range", lock_path)
        self.assertIn("mov esi, 4096", lock_path)
        success = FULL_COMMIT.split(".full_success_lock_borrowed:", 1)[1].split(
            ".full_active_root:", 1
        )[0]
        self.assertNotIn("call paging_global_lock_release", success)
        self.assertIn("cmp dword [rsp + FULL_LOCAL_LOCK_HELD], 1", FULL_COMMIT)
        failure = FULL_COMMIT.split(".full_unlock_failure:", 1)[1].split(
            ".full_record_error:", 1
        )[0]
        self.assertIn("cmp dword [rsp + FULL_LOCAL_LOCK_HELD], 0", failure)
        self.assertIn("call paging_global_lock_release", failure)

    def test_guarded_existing_path_commit_borrows_the_exact_physical_leaf_lock(self) -> None:
        self.assertIn("EXTERN paging_alias_guard_held_for_range", COMMIT)
        commit = COMMIT.split("paging_commit_map_4k:", 1)[1].split(".commit_active_root:", 1)[0]
        self.assertIn("call paging_global_lock_try_acquire", commit)
        self.assertIn("call paging_alias_guard_held_for_range", commit)
        self.assertIn("mov rdi, [rbp + PAGING_EDIT_PLAN.physical_address]", commit)
        self.assertIn("mov esi, 4096", commit)
        success = commit.split("mov [rdx], rax", 1)[1].split(".commit_active_root:", 1)[0]
        self.assertIn(".commit_success_borrowed_lock:", success)
        self.assertNotIn("call paging_global_lock_release", success.split(".commit_success_borrowed_lock:", 1)[1])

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
        register = PAGE_ACCESS.split("page_access_register_verified:", 1)[1].split(
            "page_access_zero_owned:", 1
        )[0]
        generation = register.split(
            "cmp rax, [rbx + PAGE_ACCESS_INFO.allocator_generation]", 1
        )[1].split(".reg_generation_current:", 1)[0]
        self.assertIn("mov dword [rbx + PAGE_ACCESS_INFO.mapping_count], 0", generation)
        self.assertIn("mov [rbx + PAGE_ACCESS_INFO.allocator_generation], rax", generation)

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


    def test_existing_manifest_scan_verifies_without_rebuilding(self) -> None:
        self.assertIn("cmp rdi, 4\n    je .begin_verify_manifest", SOURCE)
        mode = SOURCE.split(".begin_verify_manifest:", 1)[1].split(".begin_common:", 1)[0]
        self.assertIn("mov r11d, 2", mode)
        scan = SOURCE.split("paging_alias_scan_table:", 1)[1].split(".scan_manifest:", 1)[0]
        self.assertIn("call paging_alias_manifest_find", scan)
        verify = SOURCE.split(".manifest_verify_success:", 1)[1].split(
            ".inventory_validation_success:", 1
        )[0]
        self.assertIn("call paging_alias_manifest_validate", verify)
        self.assertNotIn("rep stosq", verify)
        self.assertIn("cmp dword [rsp + AG_LOCAL_MODE], 2", SOURCE)
        self.assertIn("operation 4 (VERIFY MANIFEST)", SOURCE)
        self.assertIn("cmp dword [rsp + AG_LOCAL_MODE], 1", SOURCE)
        self.assertIn("mov dword [rel paging_alias_manifest_ready], 0", SOURCE)
        self.assertIn("AG_LOCAL_LOCK_ACQUIRED", SOURCE)
        self.assertIn("call paging_global_lock_is_owned", SOURCE)
        self.assertIn(".manifest_verify_no_release:", SOURCE)



if __name__ == "__main__":
    unittest.main(verbosity=2)
