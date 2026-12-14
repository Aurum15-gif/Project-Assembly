#!/usr/bin/env python3
"""Reference model for M182 firmware page-table manifest and alias validation."""
from __future__ import annotations

from dataclasses import dataclass
import unittest

from test_paging_alias_guard import Root, ScanError, _scan_root, minimal_root

from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
PAGING_SPACE_SOURCE = (ROOT / "kernel/mm/paging_space.asm").read_text()
PAGING_SOURCE = (ROOT / "kernel/mm/paging.asm").read_text()
PAGING_COMMIT_SOURCE = (ROOT / "kernel/mm/paging_commit.asm").read_text()
PAGING_COMMIT_FULL_SOURCE = (ROOT / "kernel/mm/paging_commit_full.asm").read_text()
ROOT_SET_SOURCE = (ROOT / "kernel/mm/paging_root_set.asm").read_text()
APERTURE_ABI = (ROOT / "include/paging_aperture.inc").read_text()
PAGING_ABI = (ROOT / "include/paging.inc").read_text()

PAGE = 0x1000
U64_LIMIT = 1 << 64
EFI_LOADER_DATA = 2
EFI_BOOT_SERVICES_DATA = 4


def enumerate_table_pages(root: Root, visit_limit: int) -> tuple[int, ...]:
    """Return a deduplicated manifest after a complete structural tree scan."""
    _scan_root(root, 0, 0, visit_limit)
    address_limit = 1 << root.physical_bits
    manifest: set[int] = set()
    ancestors: set[int] = set()

    def visit(table_pa: int, level: int) -> None:
        if table_pa & (PAGE - 1) or table_pa + PAGE > address_limit:
            raise ScanError("invalid table extent")
        if table_pa in ancestors:
            raise ScanError("page-table cycle")
        if table_pa in manifest:
            return
        entries = root.tables.get(table_pa)
        if entries is None:
            raise ScanError("missing table backing")
        manifest.add(table_pa)
        ancestors.add(table_pa)
        try:
            for entry in entries.values():
                if not (entry & 1):
                    continue
                is_leaf = level == 1 or (level in (2, 3) and (entry & (1 << 7)))
                if not is_leaf:
                    child = entry & 0x000FFFFFFFFFF000
                    if child == 0:
                        raise ScanError("zero child table address")
                    visit(child, level - 1)
        finally:
            ancestors.remove(table_pa)

    visit(root.root_pa, root.level_count)
    if len(manifest) > visit_limit:
        raise ScanError("manifest budget exhausted")
    return tuple(sorted(manifest))


@dataclass(frozen=True)
class FirmwareDescriptor:
    base: int
    length: int
    memory_type: int
    wb: bool = True
    safe_attributes: bool = True

    @property
    def end(self) -> int:
        return self.base + self.length


def validate_firmware_table_ownership(
    manifest: tuple[int, ...], descriptors: tuple[FirmwareDescriptor, ...]
) -> bool:
    """Every page intersects exactly one safe descriptor that fully contains it."""
    for descriptor in descriptors:
        if (
            descriptor.base < 0 or descriptor.base & (PAGE - 1)
            or descriptor.length <= 0 or descriptor.length & (PAGE - 1)
            or descriptor.end > U64_LIMIT
        ):
            return False
    for pa in manifest:
        if pa < 0 or pa & (PAGE - 1) or pa + PAGE > U64_LIMIT:
            return False
        intersecting = [
            d for d in descriptors
            if d.base < pa + PAGE and d.end > pa
        ]
        if len(intersecting) != 1:
            return False
        owner = intersecting[0]
        if not (owner.base <= pa and pa + PAGE <= owner.end):
            return False
        if owner.memory_type not in (EFI_LOADER_DATA, EFI_BOOT_SERVICES_DATA):
            return False
        if not owner.wb or not owner.safe_attributes:
            return False
    return True


@dataclass(frozen=True)
class Alias:
    physical_page: int
    virtual_page: int
    present: bool = True
    writable: bool = False
    user: bool = False
    executable: bool = False
    wb: bool = True


def is_canonical_high(va: int, virtual_bits: int) -> bool:
    if not 1 <= virtual_bits <= 63 or not 0 <= va < U64_LIMIT:
        return False
    sign = (va >> (virtual_bits - 1)) & 1
    upper = va >> virtual_bits
    expected = (1 << (64 - virtual_bits)) - 1 if sign else 0
    return upper == expected and sign == 1


def validate_alias_aperture(
    manifest: tuple[int, ...],
    aliases: tuple[Alias, ...],
    aperture_base: int,
    aperture_length: int,
    virtual_bits: int = 48,
) -> bool:
    """Require a one-to-one, exact, read-only/NX/WB high-half alias per page."""
    if aperture_base & (PAGE - 1) or aperture_length <= 0 or aperture_length & (PAGE - 1):
        return False
    aperture_end = aperture_base + aperture_length
    if aperture_end > U64_LIMIT or aperture_end <= aperture_base:
        return False
    if len(aliases) != len(manifest):
        return False
    by_pa: dict[int, Alias] = {}
    seen_va: set[int] = set()
    for alias in aliases:
        if alias.physical_page in by_pa or alias.virtual_page in seen_va:
            return False
        if alias.physical_page & (PAGE - 1) or alias.virtual_page & (PAGE - 1):
            return False
        if not (aperture_base <= alias.virtual_page and alias.virtual_page + PAGE <= aperture_end):
            return False
        if not is_canonical_high(alias.virtual_page, virtual_bits):
            return False
        if not alias.present or alias.writable or alias.user or alias.executable or not alias.wb:
            return False
        by_pa[alias.physical_page] = alias
        seen_va.add(alias.virtual_page)
    return set(by_pa) == set(manifest)


def resolve_manifest_alias(
    manifest: tuple[int, ...],
    aliases: tuple[Alias, ...],
    pa: int,
    aperture_base: int,
    aperture_length: int,
    virtual_bits: int = 48,
) -> int | None:
    """No identity fallback: return only a fully validated manifest alias."""
    if pa & (PAGE - 1) or pa not in manifest:
        return None
    if not validate_alias_aperture(
        manifest, aliases, aperture_base, aperture_length, virtual_bits
    ):
        return None
    matches = [a for a in aliases if a.physical_page == pa]
    return matches[0].virtual_page if len(matches) == 1 else None


def build_aperture_alias_plan(
    manifest: tuple[int, ...],
    aperture_base: int,
    virtual_bits: int = 48,
    max_pages: int = 32768,
    slot_count: int = 65536,
) -> tuple[Alias, ...] | None:
    """Mirror the kernel open-addressed hash and use each occupied slot as its VA index."""
    if not manifest or len(manifest) > max_pages:
        return None
    if len(set(manifest)) != len(manifest):
        return None
    if slot_count <= 0 or slot_count & (slot_count - 1) or slot_count < 2 * len(manifest):
        return None
    if aperture_base & (PAGE - 1) or not is_canonical_high(aperture_base, virtual_bits):
        return None
    length = slot_count * PAGE
    end = aperture_base + length
    if end > U64_LIMIT or end <= aperture_base:
        return None
    if not is_canonical_high(end - 1, virtual_bits):
        return None

    occupied: dict[int, int] = {}
    for pa in manifest:
        if pa < 0 or pa & (PAGE - 1) or pa + PAGE > U64_LIMIT:
            return None
        slot = (((pa >> 12) * 0x7F4A7C15) & (slot_count - 1))
        for _ in range(slot_count):
            if slot not in occupied:
                occupied[slot] = pa
                break
            if occupied[slot] == pa:
                return None
            slot = (slot + 1) & (slot_count - 1)
        else:
            return None

    aliases = tuple(
        Alias(pa, aperture_base + slot * PAGE)
        for slot, pa in sorted(occupied.items())
    )
    if not validate_alias_aperture(manifest, aliases, aperture_base, length, virtual_bits):
        return None
    return aliases


@dataclass(frozen=True)
class ApertureReservation:
    root_pa: int
    root_generation: int
    aperture_base: int
    slot_count: int
    manifest_by_slot: tuple[tuple[int, int], ...]
    token: object

    @property
    def aperture_end(self) -> int:
        return self.aperture_base + self.slot_count * PAGE


def reserve_aperture_model(
    root_pa: int,
    root_generation: int,
    manifest: tuple[int, ...],
    aliases: tuple[Alias, ...],
    aperture_base: int,
    existing_ranges: tuple[tuple[int, int], ...] = (),
    virtual_bits: int = 48,
) -> ApertureReservation | None:
    """Reserve the whole sparse aperture only when its complete VA interval is unused."""
    slot_count = 65536
    length = slot_count * PAGE
    end = aperture_base + length
    if root_pa <= 0 or root_pa & (PAGE - 1) or root_generation <= 0:
        return None
    if end > U64_LIMIT or end <= aperture_base:
        return None
    if not is_canonical_high(aperture_base, virtual_bits) or not is_canonical_high(end - 1, virtual_bits):
        return None
    expected_aliases = build_aperture_alias_plan(
        manifest, aperture_base, virtual_bits, slot_count=slot_count
    )
    if aliases != expected_aliases:
        return None
    if not validate_alias_aperture(manifest, aliases, aperture_base, length, virtual_bits):
        return None
    for start, stop in existing_ranges:
        if start < 0 or stop <= start or stop > U64_LIMIT:
            return None
        if start < end and aperture_base < stop:
            return None
    manifest_by_slot = tuple(sorted(
        ((a.virtual_page - aperture_base) // PAGE, a.physical_page)
        for a in aliases
    ))
    if len(manifest_by_slot) != len(manifest):
        return None
    return ApertureReservation(
        root_pa, root_generation, aperture_base, slot_count, manifest_by_slot, object()
    )


def aperture_map_authorized(
    reservation: ApertureReservation,
    token: object,
    root_pa: int,
    root_generation: int,
    virtual_page: int,
    physical_page: int,
    *,
    map_flags: int = 1 << 2,  # PAGING_MAP_FLAG_NX: supervisor, read-only, NX, WB
    page_size: int = PAGE,
) -> bool:
    """Authorize exactly one RO/supervisor/NX/WB manifest slot for the bound root."""
    if map_flags != (1 << 2) or page_size != PAGE:
        return False
    if token is not reservation.token:
        return False
    if root_pa != reservation.root_pa or root_generation != reservation.root_generation:
        return False
    if virtual_page & (PAGE - 1) or physical_page & (PAGE - 1):
        return False
    offset = virtual_page - reservation.aperture_base
    if offset < 0 or offset >= reservation.slot_count * PAGE or offset % PAGE:
        return False
    slot = offset // PAGE
    return (slot, physical_page) in reservation.manifest_by_slot


def ordinary_mapping_overlaps_aperture(
    reservation: ApertureReservation, virtual_base: int, byte_length: int
) -> bool:
    if virtual_base < 0 or byte_length <= 0:
        return True
    end = virtual_base + byte_length
    if end > U64_LIMIT or end <= virtual_base:
        return True
    return virtual_base < reservation.aperture_end and reservation.aperture_base < end


@dataclass
class ApertureReservationRegistry:
    max_reservations: int = 64
    rows: list[ApertureReservation] | None = None
    valid: bool = True

    def __post_init__(self) -> None:
        if self.rows is None:
            self.rows = []


def registry_reserve_aperture(
    registry: ApertureReservationRegistry,
    root_pa: int,
    root_generation: int,
    manifest: tuple[int, ...],
    aliases: tuple[Alias, ...],
    aperture_base: int,
    existing_ranges: tuple[tuple[int, int], ...] = (),
    *,
    interrupts_disabled: bool,
    mutation_lock_held: bool,
    virtual_bits: int = 48,
) -> ApertureReservation | None:
    """Validate completely, then atomically publish one root-scoped reservation."""
    if not registry.valid or registry.rows is None:
        return None
    if not interrupts_disabled or not mutation_lock_held:
        return None
    if len(registry.rows) > registry.max_reservations:
        registry.valid = False
        return None
    candidate = reserve_aperture_model(
        root_pa, root_generation, manifest, aliases, aperture_base,
        existing_ranges, virtual_bits,
    )
    if candidate is None:
        return None
    for row in registry.rows:
        if row.root_pa != root_pa:
            continue
        if row.root_generation != root_generation:
            return None
        if aperture_base < row.aperture_end and row.aperture_base < candidate.aperture_end:
            return None
    if len(registry.rows) >= registry.max_reservations:
        return None
    registry.rows.append(candidate)
    return candidate


def registry_check_ordinary_range(
    registry: ApertureReservationRegistry,
    root_pa: int,
    root_generation: int,
    virtual_base: int,
    byte_length: int,
) -> bool:
    """Return true only when a well-formed registry proves no overlap."""
    if not registry.valid or registry.rows is None:
        return False
    if len(registry.rows) > registry.max_reservations:
        registry.valid = False
        return False
    if virtual_base < 0 or byte_length <= 0:
        return False
    end = virtual_base + byte_length
    if end > U64_LIMIT or end <= virtual_base:
        return False
    for row in registry.rows:
        if row.root_pa != root_pa:
            continue
        if row.root_generation != root_generation:
            return False
        if virtual_base < row.aperture_end and row.aperture_base < end:
            return False
    return True


def registry_release_aperture(
    registry: ApertureReservationRegistry,
    token: object,
    root_pa: int,
    root_generation: int,
    *,
    root_inactive: bool,
    interrupts_disabled: bool,
    mutation_lock_held: bool,
) -> bool:
    """Retire only the exact reservation after its root is proven inactive."""
    if (
        not registry.valid or registry.rows is None or not root_inactive
        or not interrupts_disabled or not mutation_lock_held
    ):
        return False
    matches = [
        row for row in registry.rows
        if row.token is token and row.root_pa == root_pa
        and row.root_generation == root_generation
    ]
    if len(matches) != 1:
        return False
    registry.rows.remove(matches[0])
    return True


@dataclass
class ApertureLifecycle:
    reservation: ApertureReservation
    manifest_fingerprint: tuple[int, ...]
    state: str = "reserved"


def begin_aperture_build(
    lifecycle: ApertureLifecycle,
    token: object,
    root_pa: int,
    root_generation: int,
    manifest: tuple[int, ...],
) -> bool:
    if lifecycle.state != "reserved":
        return False
    if token is not lifecycle.reservation.token:
        return False
    if (root_pa, root_generation) != (
        lifecycle.reservation.root_pa, lifecycle.reservation.root_generation
    ):
        return False
    if manifest != lifecycle.manifest_fingerprint:
        return False
    lifecycle.state = "building"
    return True


def verify_aperture_slots(
    lifecycle: ApertureLifecycle,
    manifest: tuple[int, ...],
    mappings: dict[int, tuple[int, tuple[bool, bool, bool, bool, str]]],
) -> bool:
    """Verify every slot: exact RO/S/NX/WB alias when occupied, absent when empty."""
    if lifecycle.state != "building" or manifest != lifecycle.manifest_fingerprint:
        lifecycle.state = "failed"
        return False
    expected = dict(lifecycle.reservation.manifest_by_slot)
    base = lifecycle.reservation.aperture_base
    if len(expected) != len(manifest) or len(set(expected.values())) != len(manifest):
        lifecycle.state = "failed"
        return False
    # Mapping tuple is (physical PA, (present, supervisor, writable, NX, cache)).
    for slot in range(lifecycle.reservation.slot_count):
        va = base + slot * PAGE
        actual = mappings.get(va)
        if slot not in expected:
            if actual is not None:
                lifecycle.state = "failed"
                return False
            continue
        if actual != (expected[slot], (True, True, False, True, "WB")):
            lifecycle.state = "failed"
            return False
    if set(mappings) != {
        base + slot * PAGE for slot in expected
    }:
        lifecycle.state = "failed"
        return False
    lifecycle.state = "verified"
    return True


class FirmwareTableManifestTests(unittest.TestCase):
    def test_manifest_includes_every_level_and_root(self) -> None:
        root = minimal_root()
        self.assertEqual(enumerate_table_pages(root, 4), (0x1000, 0x2000, 0x3000, 0x4000))

    def test_manifest_deduplicates_shared_child_tables(self) -> None:
        root = minimal_root()
        root.tables[0x2000][1] = 0x3000 | 1
        self.assertEqual(enumerate_table_pages(root, 8), (0x1000, 0x2000, 0x3000, 0x4000))

    def test_manifest_stops_at_valid_large_page_leaves(self) -> None:
        root = minimal_root()
        root.tables[0x2000] = {0: 0x40000000 | 1 | (1 << 7)}
        root.tables.pop(0x3000)
        root.tables.pop(0x4000)
        self.assertEqual(enumerate_table_pages(root, 8), (0x1000, 0x2000))

        root = minimal_root()
        root.tables[0x3000] = {0: 0x200000 | 1 | (1 << 7)}
        root.tables.pop(0x4000)
        self.assertEqual(enumerate_table_pages(root, 8), (0x1000, 0x2000, 0x3000))

    def test_manifest_rejects_root_or_child_outside_physical_width(self) -> None:
        root = minimal_root(root_pa=1 << 48)
        with self.assertRaises(ScanError):
            enumerate_table_pages(root, 8)

        root = minimal_root()
        root.physical_bits = 32
        root.tables[0x1000][1] = 0x100000000 | 1
        with self.assertRaises(ScanError):
            enumerate_table_pages(root, 8)

    def test_manifest_rejects_cycle_missing_page_and_budget_exhaustion(self) -> None:
        root = minimal_root()
        root.tables[0x1000][1] = 0x1000 | 1
        with self.assertRaises(ScanError):
            enumerate_table_pages(root, 16)
        root = minimal_root()
        del root.tables[0x3000]
        with self.assertRaises(ScanError):
            enumerate_table_pages(root, 16)
        with self.assertRaises(ScanError):
            enumerate_table_pages(minimal_root(), 3)

    def test_firmware_owner_requires_full_page_in_reserved_loader_memory(self) -> None:
        manifest = (0x1000, 0x2000)
        self.assertTrue(validate_firmware_table_ownership(
            manifest, (FirmwareDescriptor(0x1000, 0x2000, EFI_LOADER_DATA),)
        ))
        self.assertTrue(validate_firmware_table_ownership(
            manifest, (FirmwareDescriptor(0x1000, 0x1000, EFI_LOADER_DATA),
                       FirmwareDescriptor(0x2000, 0x1000, EFI_BOOT_SERVICES_DATA))
        ))
        self.assertFalse(validate_firmware_table_ownership(
            manifest, (FirmwareDescriptor(0x1000, 0x2000, 7),)
        ))
        self.assertFalse(validate_firmware_table_ownership(
            manifest, (FirmwareDescriptor(0x1000, 0x1000 + 0x800, EFI_LOADER_DATA),)
        ))
        self.assertFalse(validate_firmware_table_ownership(
            manifest, (FirmwareDescriptor(0x1000, 0x2000, EFI_LOADER_DATA),
                       FirmwareDescriptor(0x1000, 0x2000, EFI_BOOT_SERVICES_DATA))
        ))
        self.assertFalse(validate_firmware_table_ownership(
            manifest, (FirmwareDescriptor(0x1000, 0x2000, EFI_LOADER_DATA),
                       FirmwareDescriptor(0x1800, 0x1000, EFI_BOOT_SERVICES_DATA))
        ))
        self.assertFalse(validate_firmware_table_ownership(
            manifest, (FirmwareDescriptor(0x1000, U64_LIMIT, EFI_LOADER_DATA),)
        ))
        self.assertFalse(validate_firmware_table_ownership(
            manifest, (FirmwareDescriptor(0x1000, 0x2000, EFI_LOADER_DATA, wb=False),)
        ))
        self.assertFalse(validate_firmware_table_ownership(
            manifest, (FirmwareDescriptor(0x1000, 0x2000, EFI_LOADER_DATA, safe_attributes=False),)
        ))

    def test_aperture_requires_exact_ro_nx_wb_supervisor_aliases(self) -> None:
        manifest = (0x1000, 0x2000)
        aliases = (Alias(0x1000, 0xFFFF900000001000),
                   Alias(0x2000, 0xFFFF900000002000))
        self.assertTrue(validate_alias_aperture(manifest, aliases, 0xFFFF900000000000, 0x3000))
        self.assertFalse(validate_alias_aperture(manifest, aliases[:1], 0xFFFF900000000000, 0x3000))
        self.assertFalse(validate_alias_aperture(
            manifest, (aliases[0], Alias(0x2000, 0xFFFF900000002000, writable=True)),
            0xFFFF900000000000, 0x3000
        ))
        self.assertFalse(validate_alias_aperture(
            manifest, (aliases[0], Alias(0x2000, 0xFFFF900000002000, executable=True)),
            0xFFFF900000000000, 0x3000
        ))
        self.assertFalse(validate_alias_aperture(
            manifest, (aliases[0], Alias(0x2000, 0xFFFF900000002000, user=True)),
            0xFFFF900000000000, 0x3000
        ))
        self.assertFalse(validate_alias_aperture(
            manifest, (aliases[0], Alias(0x2000, 0xFFFF900000002000, wb=False)),
            0xFFFF900000000000, 0x3000
        ))

    def test_aperture_rejects_duplicate_pa_va_noncanonical_and_wrap(self) -> None:
        manifest = (0x1000, 0x2000)
        base = 0xFFFF900000000000
        valid = (Alias(0x1000, base + 0x1000), Alias(0x2000, base + 0x2000))
        self.assertFalse(validate_alias_aperture(
            manifest, (valid[0], Alias(0x1000, base + 0x2000)), base, 0x3000
        ))
        self.assertFalse(validate_alias_aperture(
            manifest, (valid[0], Alias(0x2000, base + 0x1000)), base, 0x3000
        ))
        self.assertFalse(validate_alias_aperture(
            manifest, (valid[0], Alias(0x2000, 0x0000900000002000)), base, 0x3000
        ))
        self.assertFalse(validate_alias_aperture(
            manifest, valid, 0xFFFFFFFFFFFFF000, 0x2000
        ))
        self.assertFalse(validate_alias_aperture(
            manifest, valid, base, 0x1000
        ))

    def test_five_level_canonical_aperture_addresses(self) -> None:
        base = 0xFF10000000000000
        aliases = (Alias(0x1000, base + 0x1000),)
        self.assertTrue(validate_alias_aperture((0x1000,), aliases, base, 0x2000, 57))
        self.assertFalse(validate_alias_aperture((0x1000,), aliases, base, 0x2000, 48))

    def test_manifest_resolver_has_no_identity_fallback(self) -> None:
        manifest = (0x1000, 0x2000)
        aliases = (Alias(0x1000, 0xFFFF900000001000),
                   Alias(0x2000, 0xFFFF900000002000))
        self.assertEqual(resolve_manifest_alias(manifest, aliases, 0x1000, 0xFFFF900000000000, 0x3000), 0xFFFF900000001000)
        self.assertEqual(resolve_manifest_alias(manifest, aliases, 0x2000, 0xFFFF900000000000, 0x3000), 0xFFFF900000002000)
        self.assertIsNone(resolve_manifest_alias(manifest, aliases, 0x3000, 0xFFFF900000000000, 0x3000))
        self.assertIsNone(resolve_manifest_alias(manifest, aliases, 0x1001, 0xFFFF900000000000, 0x3000))
        self.assertIsNone(resolve_manifest_alias(manifest, aliases[:1], 0x1000, 0xFFFF900000000000, 0x3000))


    def test_aperture_plan_uses_sparse_hash_slots_at_full_manifest_capacity(self) -> None:
        manifest = tuple(0x100000 + i * PAGE for i in range(32768))
        base = 0xFFFF900000000000
        aliases = build_aperture_alias_plan(manifest, base)
        self.assertIsNotNone(aliases)
        assert aliases is not None
        self.assertEqual(len(aliases), 32768)
        self.assertEqual(len({a.virtual_page for a in aliases}), 32768)
        self.assertTrue(all((a.virtual_page - base) % PAGE == 0 for a in aliases))
        self.assertTrue(validate_alias_aperture(
            manifest, aliases, base, 65536 * PAGE
        ))
        self.assertGreater(max(a.virtual_page for a in aliases) - base, 32767 * PAGE)

    def test_aperture_plan_rejects_duplicate_unaligned_and_oversized_manifests(self) -> None:
        base = 0xFFFF900000000000
        self.assertIsNone(build_aperture_alias_plan((0x1000, 0x1000), base))
        self.assertIsNone(build_aperture_alias_plan((0x1000, 0x2001), base))
        self.assertIsNone(build_aperture_alias_plan(tuple(i * PAGE for i in range(32769)), base))
        self.assertIsNone(build_aperture_alias_plan((0x1000,), 0x0000900000000000))
        self.assertIsNone(build_aperture_alias_plan((0x1000, 0x2000), 0xFFFFFFFFFFFFF000))

    def test_aperture_plan_mirrors_hash_collision_linear_probing(self) -> None:
        base = 0xFFFF900000000000
        by_hash: dict[int, int] = {}
        collision = None
        for page in range(1, 200000):
            pa = page * PAGE
            initial = ((pa >> 12) * 0x7F4A7C15) & 0xFFFF
            if initial in by_hash:
                collision = (by_hash[initial] * PAGE, pa, initial)
                break
            by_hash[initial] = page
        self.assertIsNotNone(collision)
        assert collision is not None
        first_pa, second_pa, initial = collision
        aliases = build_aperture_alias_plan((first_pa, second_pa), base)
        self.assertIsNotNone(aliases)
        assert aliases is not None
        by_pa = {a.physical_page: a.virtual_page for a in aliases}
        self.assertEqual(by_pa[first_pa], base + initial * PAGE)
        self.assertEqual(by_pa[second_pa], base + ((initial + 1) & 0xFFFF) * PAGE)

    def test_five_level_aperture_plan_checks_entire_range_canonicality(self) -> None:
        base = 0xFF10000000000000
        aliases = build_aperture_alias_plan((0x1000, 0x2000), base, 57)
        self.assertEqual(
            {a.physical_page: a.virtual_page for a in aliases},
            {0x1000: base + 0x7C15 * PAGE, 0x2000: base + 0xF82A * PAGE},
        )
        self.assertIsNone(build_aperture_alias_plan((0x1000,), base, 48))

    def test_aperture_reservation_binds_root_generation_and_occupied_slots(self) -> None:
        manifest = (0x1000, 0x2000)
        base = 0xFFFF900000000000
        aliases = build_aperture_alias_plan(manifest, base)
        self.assertIsNotNone(aliases)
        assert aliases is not None
        reservation = reserve_aperture_model(0x8000, 7, manifest, aliases, base)
        self.assertIsNotNone(reservation)
        assert reservation is not None
        by_pa = {a.physical_page: a.virtual_page for a in aliases}
        self.assertTrue(aperture_map_authorized(
            reservation, reservation.token, 0x8000, 7, by_pa[0x1000], 0x1000
        ))
        self.assertFalse(aperture_map_authorized(
            reservation, object(), 0x8000, 7, by_pa[0x1000], 0x1000
        ))
        self.assertFalse(aperture_map_authorized(
            reservation, reservation.token, 0x9000, 7, by_pa[0x1000], 0x1000
        ))
        self.assertFalse(aperture_map_authorized(
            reservation, reservation.token, 0x8000, 8, by_pa[0x1000], 0x1000
        ))
        self.assertFalse(aperture_map_authorized(
            reservation, reservation.token, 0x8000, 7, by_pa[0x1000], 0x3000
        ))
        self.assertFalse(aperture_map_authorized(
            reservation, reservation.token, 0x8000, 7, base + PAGE, 0x1000
        ))

    def test_aperture_reservation_rejects_any_existing_interval_overlap(self) -> None:
        manifest = (0x1000,)
        base = 0xFFFF900000000000
        aliases = build_aperture_alias_plan(manifest, base)
        self.assertIsNotNone(aliases)
        assert aliases is not None
        length = 65536 * PAGE
        for interval in (
            (base, base + PAGE),
            (base - PAGE, base + PAGE),
            (base + length - PAGE, base + length + PAGE),
        ):
            self.assertIsNone(reserve_aperture_model(
                0x8000, 1, manifest, aliases, base, (interval,)
            ))
        reservation = reserve_aperture_model(0x8000, 1, manifest, aliases, base)
        self.assertIsNotNone(reservation)
        assert reservation is not None
        self.assertTrue(ordinary_mapping_overlaps_aperture(reservation, base + 17 * PAGE, PAGE))
        self.assertTrue(ordinary_mapping_overlaps_aperture(reservation, base - PAGE, 2 * PAGE))
        self.assertFalse(ordinary_mapping_overlaps_aperture(reservation, base - PAGE, PAGE))

    def test_aperture_reservation_rejects_invalid_root_and_stale_aliases(self) -> None:
        manifest = (0x1000,)
        base = 0xFFFF900000000000
        aliases = build_aperture_alias_plan(manifest, base)
        self.assertIsNotNone(aliases)
        assert aliases is not None
        self.assertIsNone(reserve_aperture_model(0, 1, manifest, aliases, base))
        self.assertIsNone(reserve_aperture_model(0x8001, 1, manifest, aliases, base))
        self.assertIsNone(reserve_aperture_model(0x8000, 0, manifest, aliases, base))
        wrong_pa = (Alias(0x2000, aliases[0].virtual_page),)
        wrong_slot = (Alias(0x1000, base + PAGE),)
        self.assertIsNone(reserve_aperture_model(0x8000, 1, manifest, wrong_pa, base))
        self.assertIsNone(reserve_aperture_model(0x8000, 1, manifest, wrong_slot, base))


    def test_aperture_registry_publishes_only_after_all_reservation_checks(self) -> None:
        manifest = (0x1000, 0x2000)
        base = 0xFFFF900000000000
        aliases = build_aperture_alias_plan(manifest, base)
        self.assertIsNotNone(aliases)
        assert aliases is not None
        registry = ApertureReservationRegistry(max_reservations=2)
        self.assertIsNone(registry_reserve_aperture(
            registry, 0x8000, 1, manifest, aliases, base,
            interrupts_disabled=False, mutation_lock_held=True,
        ))
        self.assertEqual(registry.rows, [])
        self.assertIsNone(registry_reserve_aperture(
            registry, 0x8000, 1, manifest, aliases, base,
            interrupts_disabled=True, mutation_lock_held=False,
        ))
        self.assertEqual(registry.rows, [])
        self.assertIsNone(registry_reserve_aperture(
            registry, 0x8000, 1, manifest, aliases, base,
            ((base + PAGE, base + 2 * PAGE),),
            interrupts_disabled=True, mutation_lock_held=True,
        ))
        self.assertEqual(registry.rows, [])
        self.assertIsNone(registry_reserve_aperture(
            registry, 0x8000, 1, manifest, (Alias(0x3000, base),), base,
            interrupts_disabled=True, mutation_lock_held=True,
        ))
        self.assertEqual(registry.rows, [])
        reservation = registry_reserve_aperture(
            registry, 0x8000, 1, manifest, aliases, base,
            interrupts_disabled=True, mutation_lock_held=True,
        )
        self.assertIsNotNone(reservation)
        self.assertEqual(registry.rows, [reservation])

    def test_aperture_registry_is_root_generation_scoped_and_rejects_overlap(self) -> None:
        manifest = (0x1000,)
        base = 0xFFFF900000000000
        aliases = build_aperture_alias_plan(manifest, base)
        self.assertIsNotNone(aliases)
        assert aliases is not None
        registry = ApertureReservationRegistry(max_reservations=3)
        first = registry_reserve_aperture(
            registry, 0x8000, 1, manifest, aliases, base,
            interrupts_disabled=True, mutation_lock_held=True,
        )
        self.assertIsNotNone(first)
        other_root = registry_reserve_aperture(
            registry, 0x9000, 1, manifest, aliases, base,
            interrupts_disabled=True, mutation_lock_held=True,
        )
        self.assertIsNotNone(other_root)
        self.assertIsNone(registry_reserve_aperture(
            registry, 0x8000, 1, manifest, aliases, base + PAGE,
            interrupts_disabled=True, mutation_lock_held=True,
        ))
        self.assertIsNone(registry_reserve_aperture(
            registry, 0x8000, 2, manifest, aliases, base + 0x20000000,
            interrupts_disabled=True, mutation_lock_held=True,
        ))
        self.assertFalse(registry_check_ordinary_range(
            registry, 0x8000, 1, base + PAGE, PAGE
        ))
        self.assertFalse(registry_check_ordinary_range(
            registry, 0x8000, 2, base + 0x20000000, PAGE
        ))
        self.assertTrue(registry_check_ordinary_range(
            registry, 0x9000, 1, base - PAGE, PAGE
        ))

    def test_aperture_registry_release_requires_exact_token_and_inactive_root(self) -> None:
        manifest = (0x1000,)
        base = 0xFFFF900000000000
        aliases = build_aperture_alias_plan(manifest, base)
        self.assertIsNotNone(aliases)
        assert aliases is not None
        registry = ApertureReservationRegistry()
        reservation = registry_reserve_aperture(
            registry, 0x8000, 9, manifest, aliases, base,
            interrupts_disabled=True, mutation_lock_held=True,
        )
        self.assertIsNotNone(reservation)
        assert reservation is not None
        self.assertFalse(registry_release_aperture(
            registry, reservation.token, 0x8000, 9,
            root_inactive=False, interrupts_disabled=True, mutation_lock_held=True,
        ))
        self.assertFalse(registry_release_aperture(
            registry, object(), 0x8000, 9,
            root_inactive=True, interrupts_disabled=True, mutation_lock_held=True,
        ))
        self.assertEqual(registry.rows, [reservation])
        self.assertTrue(registry_release_aperture(
            registry, reservation.token, 0x8000, 9,
            root_inactive=True, interrupts_disabled=True, mutation_lock_held=True,
        ))
        self.assertEqual(registry.rows, [])

    def test_aperture_registry_fails_closed_on_corrupt_or_exhausted_state(self) -> None:
        manifest = (0x1000,)
        base = 0xFFFF900000000000
        aliases = build_aperture_alias_plan(manifest, base)
        self.assertIsNotNone(aliases)
        assert aliases is not None
        corrupt = ApertureReservationRegistry()
        corrupt.valid = False
        self.assertIsNone(registry_reserve_aperture(
            corrupt, 0x8000, 1, manifest, aliases, base,
            interrupts_disabled=True, mutation_lock_held=True,
        ))
        self.assertFalse(registry_check_ordinary_range(corrupt, 0x8000, 1, base, PAGE))
        full = ApertureReservationRegistry(max_reservations=1)
        first = registry_reserve_aperture(
            full, 0x8000, 1, manifest, aliases, base,
            interrupts_disabled=True, mutation_lock_held=True,
        )
        self.assertIsNotNone(first)
        self.assertIsNone(registry_reserve_aperture(
            full, 0x9000, 1, manifest, aliases, base,
            interrupts_disabled=True, mutation_lock_held=True,
        ))
        self.assertEqual(len(full.rows), 1)

    def test_aperture_lifecycle_requires_exact_manifest_and_root_binding(self) -> None:
        manifest = (0x1000, 0x2000)
        base = 0xFFFF900000000000
        aliases = build_aperture_alias_plan(manifest, base)
        self.assertIsNotNone(aliases)
        assert aliases is not None
        reservation = reserve_aperture_model(0x8000, 11, manifest, aliases, base)
        self.assertIsNotNone(reservation)
        assert reservation is not None
        lifecycle = ApertureLifecycle(reservation, manifest)
        self.assertFalse(begin_aperture_build(
            lifecycle, object(), 0x8000, 11, manifest
        ))
        self.assertEqual(lifecycle.state, "reserved")
        self.assertFalse(begin_aperture_build(
            lifecycle, reservation.token, 0x8000, 12, manifest
        ))
        self.assertFalse(begin_aperture_build(
            lifecycle, reservation.token, 0x8000, 11, (0x1000,)
        ))
        self.assertTrue(begin_aperture_build(
            lifecycle, reservation.token, 0x8000, 11, manifest
        ))
        self.assertFalse(begin_aperture_build(
            lifecycle, reservation.token, 0x8000, 11, manifest
        ))

    def test_aperture_verifier_checks_all_slots_and_effective_policy(self) -> None:
        manifest = (0x1000, 0x2000, 0x3000)
        base = 0xFFFF900000000000
        aliases = build_aperture_alias_plan(manifest, base)
        self.assertIsNotNone(aliases)
        assert aliases is not None
        reservation = reserve_aperture_model(0x8000, 3, manifest, aliases, base)
        self.assertIsNotNone(reservation)
        assert reservation is not None
        expected = dict(reservation.manifest_by_slot)
        mappings = {
            base + slot * PAGE: (pa, (True, True, False, True, "WB"))
            for slot, pa in expected.items()
        }
        lifecycle = ApertureLifecycle(reservation, manifest, "building")
        self.assertTrue(verify_aperture_slots(lifecycle, manifest, mappings))
        self.assertEqual(lifecycle.state, "verified")

        # An occupied slot with a writable or executable effective alias fails.
        for bad_policy in (
            (True, True, True, True, "WB"),
            (True, True, False, False, "WB"),
            (True, False, False, True, "WB"),
            (True, True, False, True, "UC"),
        ):
            bad = dict(mappings)
            va = next(iter(bad))
            bad[va] = (bad[va][0], bad_policy)
            failed = ApertureLifecycle(reservation, manifest, "building")
            self.assertFalse(verify_aperture_slots(failed, manifest, bad))
            self.assertEqual(failed.state, "failed")

        # An empty hash slot must stay absent; no extra alias is permitted.
        hole = next(slot for slot in range(65536) if slot not in expected)
        with_hole = dict(mappings)
        with_hole[base + hole * PAGE] = (0x9000, (True, True, False, True, "WB"))
        failed = ApertureLifecycle(reservation, manifest, "building")
        self.assertFalse(verify_aperture_slots(failed, manifest, with_hole))
        self.assertEqual(failed.state, "failed")

    def test_aperture_verifier_fails_closed_on_manifest_drift_or_partial_install(self) -> None:
        manifest = (0x1000, 0x2000)
        base = 0xFFFF900000000000
        aliases = build_aperture_alias_plan(manifest, base)
        self.assertIsNotNone(aliases)
        assert aliases is not None
        reservation = reserve_aperture_model(0x8000, 4, manifest, aliases, base)
        self.assertIsNotNone(reservation)
        assert reservation is not None
        good = {
            base + slot * PAGE: (pa, (True, True, False, True, "WB"))
            for slot, pa in reservation.manifest_by_slot
        }
        drift = ApertureLifecycle(reservation, manifest, "building")
        self.assertFalse(verify_aperture_slots(drift, (0x1000,), good))
        self.assertEqual(drift.state, "failed")
        partial = dict(good)
        partial.pop(next(iter(partial)))
        failed = ApertureLifecycle(reservation, manifest, "building")
        self.assertFalse(verify_aperture_slots(failed, manifest, partial))
        self.assertEqual(failed.state, "failed")
        self.assertFalse(verify_aperture_slots(failed, manifest, good))

    def test_existing_space_ledger_page_limit_exceeds_manifest_budget(self) -> None:
        from pathlib import Path

        root = Path(__file__).resolve().parents[1]
        paging_abi = (root / "include" / "paging.inc").read_text()
        paging_space = (root / "kernel" / "mm" / "paging_space.asm").read_text()
        self.assertIn("%define PAGING_SPACE_MAX_PAGES_PER_MAP  65536", paging_abi)
        register = paging_space.split("paging_space_register_verified:", 1)[1].split(
            "paging_space_unregister_unmapped:", 1
        )[0]
        self.assertIn("PAGING_SPACE_MAX_PAGES_PER_MAP", register)
        self.assertIn("call paging_walk_virtual", register)
        self.assertIn("PAGING_RESULT.physical_address", register)
        self.assertIn("PAGING_RESULT_NO_EXECUTE", paging_abi)
        # This API records one contiguous PA extent, not an arbitrary PA->VA set.
        self.assertIn("add qword [rsp + SPACE_LOCAL_PA], 4096", register)
        self.assertIn("cmp rax, [rsp + SPACE_LOCAL_PA]", register)


class ApertureRegistrySourceContractTests(unittest.TestCase):
    def test_registry_is_distinct_root_scoped_and_bounded(self) -> None:
        self.assertIn("%define PAGING_APERTURE_MAX_RESERVATIONS 16", APERTURE_ABI)
        self.assertIn("struc PAGING_APERTURE_ROW", APERTURE_ABI)
        self.assertIn("PAGING_APERTURE_ROW_size != 96", APERTURE_ABI)
        self.assertIn("PAGING_APERTURE_ROW.root_generation", PAGING_SPACE_SOURCE)
        self.assertIn("PAGING_APERTURE_ROW.manifest_fingerprint", PAGING_SPACE_SOURCE)
        self.assertIn("paging_aperture_registry_validate_internal", PAGING_SPACE_SOURCE)
        self.assertIn("PAGING_APERTURE_ERROR_REGISTRY", PAGING_SPACE_SOURCE)

    def test_reservation_requires_locked_inactive_root_and_sealed_manifest(self) -> None:
        block = PAGING_SPACE_SOURCE.split("paging_aperture_reserve:", 1)[1].split("paging_aperture_release:", 1)[0]
        self.assertIn("test rax, 0x200", block)
        self.assertIn("call paging_global_lock_try_acquire", block)
        self.assertIn("call paging_root_set_validate_locked", block)
        self.assertIn("call paging_space_validate_pair", block)
        self.assertIn("call paging_alias_manifest_validate", block)
        self.assertIn("PAGING_ROOT_FLAG_VALID | PAGING_ROOT_FLAG_INACTIVE", block)
        self.assertIn("PAGING_APERTURE_SIZE", block)
        self.assertIn("PAGING_ALIAS_MANIFEST_HASH_SLOTS", block)
        self.assertIn("PAGING_ERROR_NOT_PRESENT", block)
        self.assertIn("mov dword [rel paging_aperture_registry_state], 2", block)
        self.assertIn("mov dword [rel paging_aperture_registry_state], PAGING_APERTURE_REGISTRY_VALID", block)
        self.assertIn("PAGING_APERTURE_ROW.root_set_pointer", block)

    def test_planner_and_ledger_reject_full_reserved_interval(self) -> None:
        self.assertIn("EXTERN paging_aperture_check_range", PAGING_SOURCE)
        self.assertIn("call paging_aperture_check_range", PAGING_SOURCE)
        self.assertIn("GLOBAL paging_aperture_check_range", PAGING_SPACE_SOURCE)
        self.assertIn("call paging_aperture_check_range", PAGING_SPACE_SOURCE)
        self.assertIn("PAGING_APERTURE_ERROR_RESERVED", PAGING_SPACE_SOURCE)

    def test_release_requires_exact_capability_and_absent_translations(self) -> None:
        block = PAGING_SPACE_SOURCE.split("paging_aperture_release:", 1)[1].split("SECTION .bss", 1)[0]
        self.assertIn("PAGING_APERTURE_ROW.capability", block)
        self.assertIn("PAGING_APERTURE_ROW.root_generation", block)
        self.assertIn("call paging_space_validate_pair", block)
        self.assertIn("PAGING_ERROR_NOT_PRESENT", block)
        self.assertIn("PAGING_APERTURE_ERROR_MAPPED", block)

    def test_root_teardown_refuses_live_aperture_reservations(self) -> None:
        self.assertIn("EXTERN paging_aperture_root_has_reservation", ROOT_SET_SOURCE)
        unregister = ROOT_SET_SOURCE.split("paging_root_set_unregister_inactive:", 1)[1].split(
            "paging_root_set_finalize_retired:", 1
        )[0]
        finalize = ROOT_SET_SOURCE.split("paging_root_set_finalize_retired:", 1)[1]
        self.assertIn("call paging_aperture_root_has_reservation", unregister)
        self.assertIn("PAGING_ROOT_SET_STATUS_NOT_EMPTY", unregister)
        self.assertIn("call paging_aperture_root_has_reservation", finalize)
        self.assertIn(".finalize_not_empty", finalize)


    def test_capability_authorizes_only_exact_ro_supervisor_nx_wb_manifest_slots(self) -> None:
        root_pa = 0x1000
        manifest = (0x2000, 0x3000, 0x4000)
        aliases = build_aperture_alias_plan(manifest, 0xFFFF800000000000, 48)
        reservation = reserve_aperture_model(
            root_pa, 9, manifest, aliases, 0xFFFF800000000000
        )
        self.assertIsNotNone(reservation)
        assert reservation is not None
        item = aliases[0]
        self.assertTrue(
            aperture_map_authorized(
                reservation, reservation.token, root_pa, 9,
                item.virtual_page, item.physical_page,
            )
        )
        self.assertFalse(
            aperture_map_authorized(
                reservation, reservation.token, root_pa, 9,
                item.virtual_page, item.physical_page, map_flags=0,
            )
        )
        self.assertFalse(
            aperture_map_authorized(
                reservation, reservation.token, root_pa, 9,
                item.virtual_page, item.physical_page, map_flags=(1 << 0) | (1 << 2),
            )
        )
        self.assertFalse(
            aperture_map_authorized(
                reservation, reservation.token, root_pa, 9,
                item.virtual_page, item.physical_page, map_flags=(1 << 1) | (1 << 2),
            )
        )
        self.assertFalse(
            aperture_map_authorized(
                reservation, reservation.token, root_pa, 9,
                item.virtual_page, item.physical_page, map_flags=(1 << 3) | (1 << 2),
            )
        )
        self.assertFalse(
            aperture_map_authorized(
                reservation, reservation.token, root_pa, 9,
                item.virtual_page, item.physical_page, page_size=0x200000,
            )
        )

    def test_planner_and_both_commit_backends_revalidate_capability(self) -> None:
        self.assertIn("call paging_aperture_authorize_plan", PAGING_SOURCE)
        self.assertIn("call paging_aperture_authorize_commit", PAGING_COMMIT_SOURCE)
        self.assertIn("call paging_aperture_authorize_commit", PAGING_COMMIT_FULL_SOURCE)
        plan = PAGING_SPACE_SOURCE.split("paging_aperture_authorize_plan:", 1)[1].split(
            "paging_aperture_authorize_commit:", 1
        )[0]
        commit = PAGING_SPACE_SOURCE.split("paging_aperture_authorize_commit:", 1)[1]
        self.assertIn("PAGING_MAP_FLAG_NX", plan)
        self.assertIn("PAGING_APERTURE_ROW_BUILDING", commit)
        self.assertIn("PAGING_SPACE_INFO.generation", commit)
        self.assertIn("PAGING_ROOT_SET_INFO.generation", commit)
        self.assertIn("call paging_alias_manifest_validate", commit)
        self.assertIn("PAGING_APERTURE_ROW.manifest_fingerprint", commit)


    def test_capability_is_revalidated_at_commit_after_callbacks(self) -> None:
        self.assertIn("PAGING_EDIT_CONTEXT.reserved", PAGING_SOURCE)
        self.assertIn("PAGING_COMMIT_CONTEXT.reserved", PAGING_COMMIT_SOURCE)
        self.assertIn("PAGING_COMMIT_CONTEXT.reserved", PAGING_COMMIT_FULL_SOURCE)
        simple = PAGING_COMMIT_SOURCE.split("call paging_aperture_authorize_commit", 1)[0]
        full = PAGING_COMMIT_FULL_SOURCE.split("call paging_aperture_authorize_commit", 1)[0]
        self.assertIn("call paging_mapping_policy_validate", simple)
        self.assertIn("call paging_mapping_policy_validate", full)
        self.assertIn("call paging_aperture_authorize_commit", PAGING_COMMIT_SOURCE)
        self.assertIn("call paging_aperture_authorize_commit", PAGING_COMMIT_FULL_SOURCE)


    def test_production_verifier_scans_all_slots_and_publishes_verified_state(self) -> None:
        block = PAGING_SPACE_SOURCE.split("paging_aperture_verify:", 1)[1]
        self.assertIn("PAGING_ALIAS_MANIFEST_HASH_SLOTS", block)
        self.assertIn("PAGING_ERROR_NOT_PRESENT", block)
        self.assertIn("PAGING_RESULT_PRESENT | PAGING_RESULT_NO_EXECUTE", block)
        self.assertIn("PAGING_RESULT.page_size", block)
        self.assertIn("PAGING_RESULT.leaf_entry", block)
        self.assertIn("test rax, 0x19E", block)
        self.assertIn("bt rax, 63", block)
        self.assertIn("PAGING_RESULT_WRITE_THROUGH", PAGING_SOURCE)
        self.assertIn("PAGING_RESULT_CACHE_DISABLE", PAGING_SOURCE)
        self.assertIn("PAGING_RESULT_PAT", PAGING_SOURCE)
        self.assertIn("PAGING_RESULT_WRITE_THROUGH", PAGING_ABI)
        self.assertIn("PAGING_RESULT_CACHE_DISABLE", PAGING_ABI)
        self.assertIn("PAGING_RESULT_PAT", PAGING_ABI)
        self.assertIn("call paging_alias_manifest_validate", block)
        self.assertIn("PAGING_APERTURE_ROW_VERIFIED", block)
        self.assertIn("PAGING_APERTURE_ERROR_VERIFY", block)


    def test_aperture_table_resolver_requires_verified_token_and_exact_manifest_slot(self) -> None:
        self.assertIn("PAGING_APERTURE_RESOLVER_CONTEXT_size != 56", APERTURE_ABI)
        block = PAGING_SPACE_SOURCE.split("paging_aperture_table_resolver:", 1)[1]
        self.assertIn("PAGING_APERTURE_RESOLVER_VERIFYING", block)
        self.assertIn("PAGING_APERTURE_RESOLVER_BOUND", block)
        self.assertIn("call paging_global_lock_is_owned", block)
        self.assertIn("call paging_global_lock_try_acquire", block)
        self.assertIn("call paging_global_lock_release", block)
        self.assertIn("mov qword [rsp], 1", block)
        self.assertIn("pushfq", block)
        self.assertIn("test rax, 0x200", block)
        self.assertIn("sub rsp, 24", block)
        self.assertIn("add rsp, 24", block)
        self.assertIn("call paging_aperture_registry_validate_internal", block)
        self.assertIn("PAGING_APERTURE_ROW_VERIFIED", block)
        self.assertIn("call paging_alias_manifest_find", block)
        self.assertIn("PAGING_APERTURE_ROW.virtual_base", block)
        self.assertIn("PAGING_APERTURE_ROW.virtual_end", block)
        self.assertIn(".apresolver_recheck:", block)


if __name__ == "__main__":
    unittest.main(verbosity=2)
