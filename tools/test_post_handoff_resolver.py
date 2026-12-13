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
ALIAS_GUARD_SOURCE = (ROOT / "kernel/mm/paging_alias_guard.asm").read_text()
ENTRY_SOURCE = (ROOT / "kernel/entry.asm").read_text()
PAGING_COMMIT_SOURCE = (ROOT / "kernel/mm/paging_commit.asm").read_text()
PAGING_COMMIT_FULL_SOURCE = (ROOT / "kernel/mm/paging_commit_full.asm").read_text()
PAGING_POLICY_SOURCE = (ROOT / "kernel/mm/paging_map_policy.asm").read_text()
ROOT_SET_SOURCE = (ROOT / "kernel/mm/paging_root_set.asm").read_text()
APERTURE_ABI = (ROOT / "include/paging_aperture.inc").read_text()
ADDRESS_SPACE_BUILD_SOURCE = (ROOT / "kernel/mm/address_space_build.asm").read_text()
ADDRESS_SPACE_BUILD_ABI = (ROOT / "include/address_space_build.inc").read_text()
PAGING_ABI = (ROOT / "include/paging.inc").read_text()
PAGE_ALLOCATOR_SOURCE = (ROOT / "kernel/mm/page_allocator.asm").read_text()
PAGE_ALLOCATOR_ABI = (ROOT / "include/page_allocator.inc").read_text()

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



@dataclass(frozen=True)
class ApertureActivationReservation:
    root_pa: int
    root_set_identity: object
    root_set_generation: int
    space_generation: int
    state: str


def aperture_root_activation_ready(
    reservations: tuple[ApertureActivationReservation, ...],
    root_set_identity: object,
    root_pa: int,
    root_set_generation: int,
    space_generation: int | None = None,
) -> bool:
    """Every reservation for this root must be VERIFIED and generation-bound."""
    for reservation in reservations:
        if reservation.root_pa != root_pa:
            continue
        if reservation.root_set_identity is not root_set_identity:
            return False
        if reservation.root_set_generation != root_set_generation:
            return False
        if space_generation is not None and reservation.space_generation != space_generation:
            return False
        if reservation.state != "verified":
            return False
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


    def test_mapping_policy_accepts_only_paired_aperture_reserved_pointer(self) -> None:
        block = PAGING_POLICY_SOURCE.split("paging_mapping_policy_validate:", 1)[1]
        self.assertIn("PAGING_COMMIT_CONTEXT.reserved2", block)
        self.assertIn("PAGING_COMMIT_CONTEXT.edit_context", block)
        self.assertIn("PAGING_EDIT_CONTEXT.reserved", block)
        self.assertIn("PAGING_EDIT_CONTEXT_size", block)
        self.assertIn(".reserved_pointer_valid:", block)
        self.assertIn("mov rax, [rbx + PAGING_COMMIT_CONTEXT.reserved]", block)
        self.assertIn("test rax, rax", block)
        self.assertIn("call paging_aperture_authorize_commit", PAGING_COMMIT_FULL_SOURCE)

    def test_aperture_exact_plan_is_checked_before_allocator_callbacks(self) -> None:
        block = PAGING_COMMIT_FULL_SOURCE.split(
            "; Aperture commits must prove the exact manifest slot", 1
        )[1].split(".full_aperture_plan_authorized:", 1)[0]
        self.assertIn("call paging_aperture_authorize_plan", block)
        self.assertIn("PAGING_EDIT_PLAN.virtual_address", block)
        self.assertIn("PAGING_EDIT_PLAN.physical_address", block)
        self.assertIn("PAGING_EDIT_PLAN.map_flags", block)
        self.assertIn("PAGE_ALLOCATOR_PAGE_SIZE", block)
        self.assertIn(
            "cmp qword [r12 + PAGING_EDIT_CONTEXT.reserved], 0", block
        )
        self.assertIn("je .full_aperture_plan_authorized", block)
        gate = PAGING_COMMIT_FULL_SOURCE.index("call paging_aperture_authorize_plan")
        allocation = PAGING_COMMIT_FULL_SOURCE.index(".full_allocate_loop:")
        alias_proof = PAGING_COMMIT_FULL_SOURCE.rfind(
            "call paging_full_verify_writable_alias", 0, gate
        )
        lock_acquire = PAGING_COMMIT_FULL_SOURCE.rfind(
            "call paging_global_lock_try_acquire", 0, gate
        )
        self.assertLess(lock_acquire, alias_proof)
        self.assertLess(alias_proof, gate)
        self.assertLess(gate, allocation)
        self.assertIn("call paging_aperture_authorize_commit", PAGING_COMMIT_FULL_SOURCE)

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


    def test_root_activation_requires_every_matching_aperture_reservation_verified(self) -> None:
        root_set = object()
        unrelated_root_set = object()
        verified = ApertureActivationReservation(0x8000, root_set, 9, 12, "verified")
        other_root = ApertureActivationReservation(0x9000, unrelated_root_set, 2, 3, "building")
        self.assertTrue(aperture_root_activation_ready(
            (verified, other_root), root_set, 0x8000, 9
        ))
        self.assertTrue(aperture_root_activation_ready(
            (verified, other_root), root_set, 0x8000, 9, 12
        ))
        self.assertFalse(aperture_root_activation_ready(
            (verified,), unrelated_root_set, 0x8000, 9
        ))
        self.assertFalse(aperture_root_activation_ready(
            (verified,), root_set, 0x8000, 10
        ))
        self.assertFalse(aperture_root_activation_ready(
            (verified,), root_set, 0x8000, 9, 13
        ))
        for state in ("reserved", "building", "failed"):
            pending = ApertureActivationReservation(0x8000, root_set, 9, 12, state)
            self.assertFalse(aperture_root_activation_ready(
                (verified, pending), root_set, 0x8000, 9, 12
            ))
        self.assertTrue(aperture_root_activation_ready((), root_set, 0x8000, 9, 12))


    def test_production_aperture_verifier_checks_all_slots_and_gates_activation(self) -> None:
        self.assertIn("PAGING_APERTURE_ROW_FAILED", APERTURE_ABI)
        self.assertIn("PAGING_APERTURE_ERROR_VERIFY", APERTURE_ABI)
        verifier = PAGING_SPACE_SOURCE.split("paging_aperture_verify:", 1)[1].split(
            "paging_aperture_root_activation_ready:", 1
        )[0]
        self.assertIn("PAGING_ALIAS_MANIFEST_HASH_SLOTS", verifier)
        self.assertIn("call paging_walk_virtual", verifier)
        self.assertIn("paging_space_checked_table_resolver", verifier)
        self.assertIn("PAGING_ERROR_NOT_PRESENT", verifier)
        self.assertIn("PAGING_RESULT_NO_EXECUTE", verifier)
        self.assertIn("PAGING_RESULT_WRITABLE", verifier)
        self.assertIn("PAGING_RESULT_USER", verifier)
        self.assertIn("PAGING_RESULT.leaf_entry", verifier)
        self.assertIn("PAGING_RESULT_WRITE_THROUGH", verifier)
        self.assertIn("PAGING_RESULT_CACHE_DISABLE", verifier)
        self.assertIn("PAGING_RESULT_PAT", verifier)
        self.assertIn("PAGING_RESULT_WRITE_THROUGH", PAGING_ABI)
        self.assertIn("PAGING_RESULT_CACHE_DISABLE", PAGING_ABI)
        self.assertIn("PAGING_RESULT_PAT", PAGING_ABI)
        self.assertIn("cache_policy_range_is_wb", verifier)
        self.assertIn("PAGING_ROOT_DESCRIPTOR.table_resolver", verifier)
        self.assertIn("PAGING_ROOT_DESCRIPTOR.owner_cookie", verifier)
        self.assertIn("PAGING_APERTURE_ROW_FAILED", verifier)
        self.assertIn("PAGING_APERTURE_ROW_VERIFIED", verifier)
        readiness = PAGING_SPACE_SOURCE.split(
            "paging_aperture_root_activation_ready:", 1
        )[1]
        self.assertIn("PAGING_APERTURE_ROW_VERIFIED", readiness)
        self.assertIn("PAGING_APERTURE_ROW.root_set_pointer", readiness)
        self.assertIn("PAGING_ROOT_SET_INFO.generation", readiness)
        self.assertIn("PAGING_SPACE_INFO.generation", readiness)
        self.assertEqual(ROOT_SET_SOURCE.count("call paging_aperture_root_activation_ready"), 2)
    def test_aperture_resolver_context_abi_is_defined_and_fixed_size(self) -> None:
        self.assertIn("PAGING_APERTURE_RESOLVER_VERIFYING 1", APERTURE_ABI)
        self.assertIn("PAGING_APERTURE_RESOLVER_BOUND     2", APERTURE_ABI)
        self.assertIn("struc PAGING_APERTURE_RESOLVER_CONTEXT", APERTURE_ABI)
        for field in (
            ".root_set_info:         resq 1",
            ".space_info:            resq 1",
            ".root_physical:         resq 1",
            ".root_generation:       resq 1",
            ".root_set_generation:   resq 1",
            ".manifest_generation:   resq 1",
            ".capability:            resq 1",
            ".flags:                 resd 1",
            ".reserved:              resd 1",
        ):
            self.assertIn(field, APERTURE_ABI)
        self.assertIn("PAGING_APERTURE_RESOLVER_CONTEXT_size != 64", APERTURE_ABI)
        for field, offset in (
            ("root_set_info", 0), ("space_info", 8), ("root_physical", 16),
            ("root_generation", 24), ("root_set_generation", 32),
            ("manifest_generation", 40), ("capability", 48),
            ("flags", 56), ("reserved", 60),
        ):
            self.assertIn(f"PAGING_APERTURE_RESOLVER_CONTEXT.{field} != {offset}", APERTURE_ABI)


    def test_aperture_table_resolver_requires_verified_token_and_exact_manifest_slot(self) -> None:
        self.assertIn("PAGING_APERTURE_RESOLVER_CONTEXT_size != 64", APERTURE_ABI)
        block = PAGING_SPACE_SOURCE.split("paging_aperture_table_resolver:", 1)[1]
        self.assertIn("PAGING_APERTURE_RESOLVER_VERIFYING", block)
        self.assertIn("PAGING_APERTURE_RESOLVER_BOUND", block)
        self.assertIn("call paging_global_lock_is_owned", block)
        self.assertIn("call paging_global_lock_try_acquire", block)
        self.assertIn("call paging_global_lock_release", block)
        self.assertIn("PAGING_SPACE_INFO.generation", block)
        self.assertIn("PAGING_SPACE_FLAG_SEALED", block)
        self.assertIn("pushfq", block)
        self.assertIn("mov qword [rsp], 1", block)
        self.assertIn("sub rsp, 24", block)
        self.assertIn("add rsp, 24", block)
        self.assertIn("call paging_aperture_registry_validate_internal", block)
        self.assertIn("PAGING_SPACE_INFO.generation", block)
        self.assertIn("PAGING_SPACE_INFO.root_physical", block)
        self.assertIn("PAGING_APERTURE_ROW_VERIFIED", block)
        self.assertIn("call paging_alias_manifest_find", block)
        self.assertIn("PAGING_APERTURE_ROW.virtual_base", block)
        self.assertIn("PAGING_APERTURE_ROW.virtual_end", block)
        self.assertIn(".apresolver_recheck:", block)


    def test_aperture_bind_cache_and_guard_contexts_are_disjoint(self) -> None:
        block = PAGING_SPACE_SOURCE.split(
            "paging_aperture_bind_root_resolver:", 1
        )[1]
        cache_section = block.split(
            "; Populate the entire immutable cookie", 1
        )[0]
        check = cache_section.split(
            "; Operation 4 reads the cache snapshot while mutating the guard record.",
            1,
        )[1]
        self.assertIn("mov rdi, [rsp + 80]", check)
        self.assertIn("mov esi, CACHE_POLICY_INFO_size", check)
        self.assertIn("mov rdx, [rsp + 88]", check)
        self.assertIn("mov ecx, PAGING_ALIAS_GUARD_CONTEXT_size", check)
        self.assertIn("call paging_space_ranges_disjoint", check)
        self.assertIn("jne .apbind_context", check)


    def test_aperture_bind_contexts_are_disjoint_from_root_inventory(self) -> None:
        block = PAGING_SPACE_SOURCE.split(
            "paging_aperture_bind_root_resolver:", 1
        )[1]
        guard_section = block.split(
            "; The cache snapshot is read-only", 1
        )[0]
        cache_section = block.split(
            "; The cache snapshot is read-only", 1
        )[1].split(
            "; Populate the entire immutable cookie", 1
        )[0]
        for section, base, size in (
            (guard_section, "[rsp + 88]", "PAGING_ALIAS_GUARD_CONTEXT_size"),
            (cache_section, "[rsp + 80]", "CACHE_POLICY_INFO_size"),
        ):
            self.assertIn(f"mov rdi, {base}", section)
            self.assertIn(f"mov esi, {size}", section)
            self.assertIn("mov rdx, rbx", section)
            self.assertIn("mov ecx, PAGING_ROOT_SET_INFO_size", section)
            self.assertIn(
                "mov rdx, [rbx + PAGING_ROOT_SET_INFO.roots_pointer]",
                section,
            )
            self.assertIn(
                "mov ecx, [rbx + PAGING_ROOT_SET_INFO.capacity]",
                section,
            )
            self.assertIn("imul rcx, PAGING_ROOT_DESCRIPTOR_size", section)
            self.assertIn("call paging_space_ranges_disjoint", section)
        for pointer, size in (
            ("r14", "PAGING_APERTURE_RESOLVER_CONTEXT_size"),
            ("[rsp + 88]", "PAGING_ALIAS_GUARD_CONTEXT_size"),
            ("[rsp + 80]", "CACHE_POLICY_INFO_size"),
        ):
            sidecar_check = (
                f"    mov rdi, {pointer}\n"
                f"    mov esi, {size}\n"
                "    lea rdx, [rel paging_aperture_build_sidecars]\n"
                "    mov ecx, PAGING_APERTURE_MAX_RESERVATIONS * PAGING_APERTURE_BUILD_SIDECAR_size\n"
                "    call paging_space_ranges_disjoint\n"
                "    cmp eax, 1\n"
                "    jne .apbind_context"
            )
            self.assertIn(sidecar_check, block)

    def test_aperture_bind_checks_guard_context_extent_before_dereference(self) -> None:
        block = PAGING_SPACE_SOURCE.split(
            "paging_aperture_bind_root_resolver:", 1
        )[1]
        extent_check = block.index(
            "add rax, PAGING_ALIAS_GUARD_CONTEXT_size"
        )
        guard_deref = block.index(
            "mov rax, [r10 + PAGING_ALIAS_GUARD_CONTEXT.root_set]"
        )
        self.assertLess(extent_check, guard_deref)
        self.assertIn("jc .apbind_input_nostack", block[:guard_deref])

    def test_aperture_bind_guard_mismatch_does_not_release_unacquired_lock(self) -> None:
        block = PAGING_SPACE_SOURCE.split(
            "paging_aperture_bind_root_resolver:", 1
        )[1]
        prelock = block.split("call paging_global_lock_try_acquire", 1)[0]
        self.assertIn("cmp rax, rbx", prelock)
        self.assertIn("jne .apbind_fail_nolock", prelock)
        self.assertNotIn("jne .apbind_context", prelock)
        self.assertIn(".apbind_fail_nolock:", block)
        self.assertIn(".apbind_release:", block)
        release = block.split(".apbind_release:", 1)[1].split(".apbind_return:", 1)[0]
        self.assertIn("call paging_global_lock_release", release)

    def test_address_space_activation_gate_verifies_then_binds_exact_aperture(self) -> None:
        self.assertIn("address_space_build_bind_aperture_resolver", ADDRESS_SPACE_BUILD_ABI)
        block = ADDRESS_SPACE_BUILD_SOURCE.split(
            "address_space_build_bind_aperture_resolver:", 1
        )[1].split("; Final activation-readiness gate", 1)[0]
        self.assertIn("PAGING_ALIAS_GUARD_CONTEXT.root_set", block)
        self.assertIn("PAGING_ALIAS_GUARD_CONTEXT_size", block)
        self.assertIn("add rax, PAGING_ALIAS_GUARD_CONTEXT_size", block)
        self.assertIn("call paging_aperture_verify", block)
        verify_call = block.index("call paging_aperture_verify")
        self.assertIn("mov r8, r15", block[:verify_call])
        self.assertIn("call paging_aperture_bind_root_resolver", block)
        self.assertLess(
            block.index("call paging_aperture_verify"),
            block.index("call paging_aperture_bind_root_resolver"),
        )
        self.assertIn("mov [rsp], r10", block)
        self.assertIn("mov r9, r15", block)
        self.assertIn("mov r8, r14", block)
        self.assertIn("test rax, 0x200", block)
        self.assertIn("PAGING_APERTURE_ERROR_IF_ENABLED", block)

    def test_aperture_resolver_binding_is_verified_atomic_and_preserves_owner_validation(self) -> None:
        block = PAGING_SPACE_SOURCE.split("paging_aperture_bind_root_resolver:", 1)[1]
        self.assertIn("PAGING_APERTURE_ROW_VERIFIED", block)
        self.assertIn("PAGING_SPACE_INFO.generation", block)
        self.assertIn("call paging_root_set_validate_locked", block)
        self.assertIn("call paging_space_validate_pair", block)
        self.assertIn("call paging_alias_manifest_validate", block)
        self.assertIn("call paging_space_ranges_disjoint", block)
        self.assertIn("PAGING_ROOT_FLAG_VALID | PAGING_ROOT_FLAG_INACTIVE", block)
        self.assertIn("PAGING_ROOT_DESCRIPTOR.table_owner_validator", block)
        self.assertIn("PAGING_ROOT_DESCRIPTOR.owner_cookie", block)
        self.assertIn("PAGING_SPACE_CONTEXT.table_resolver", block)
        self.assertIn("PAGING_SPACE_CONTEXT.table_owner_validator", block)
        self.assertIn("PAGING_ALIAS_MANIFEST_HASH_SLOTS * 8", block)
        self.assertIn("PAGING_ALIAS_GUARD_CONTEXT_size", block)
        self.assertIn("PAGING_ALIAS_GUARD_CONTEXT.root_set", block)
        self.assertIn("cmp rax, rbx", block)
        self.assertIn("CACHE_POLICY_INFO_size", block)
        self.assertIn("PAGING_APERTURE_ERROR_VERIFY", block)
        self.assertIn("paging_aperture_registry_state", block)
        self.assertIn("paging_alias_manifest_ready", block)
        self.assertIn("paging_global_mutation_lock", block)
        self.assertIn("PAGING_APERTURE_RESOLVER_CONTEXT.space_info", block)
        self.assertIn("PAGING_APERTURE_RESOLVER_CONTEXT.flags], PAGING_APERTURE_RESOLVER_VERIFYING", block)
        self.assertIn("call paging_alias_guard_callback", block)
        self.assertIn("mov edi, 4", block)
        self.assertIn("PAGING_APERTURE_RESOLVER_CONTEXT.flags], PAGING_APERTURE_RESOLVER_BOUND", block)
        self.assertLess(
            block.index("PAGING_APERTURE_RESOLVER_VERIFYING"),
            block.index("call paging_alias_guard_callback"),
        )
        self.assertLess(
            block.index("call paging_alias_guard_callback"),
            block.index("PAGING_APERTURE_RESOLVER_BOUND"),
        )
        self.assertIn("PAGING_ROOT_DESCRIPTOR.table_resolver], rax", block)
        self.assertIn("PAGING_ROOT_DESCRIPTOR.resolver_cookie], r14", block)
        self.assertIn(".apbind_rollback_common:", block)
        self.assertIn("PAGING_APERTURE_ERROR_IF_ENABLED", block)



    def test_manifest_rebuild_invalidates_only_after_acquiring_global_lock(self) -> None:
        block = ALIAS_GUARD_SOURCE.split(
            "paging_alias_guard_callback:", 1
        )[1].split("; Read-only proof for registry claim/release callers", 1)[0]
        lock_attempt = block.index("call paging_global_lock_try_acquire")
        ready_invalidate = block.index(
            "mov dword [rel paging_alias_manifest_ready], 0"
        )
        generation_invalidate = block.index(
            "mov qword [rel paging_alias_manifest_generation], 0"
        )
        self.assertLess(lock_attempt, ready_invalidate)
        self.assertLess(lock_attempt, generation_invalidate)
        lock_failure = block.split(".begin_locked:", 1)[1].split(
            ".release_lock_failure:", 1
        )[0]
        self.assertNotIn("paging_alias_manifest_ready", lock_failure)
        self.assertNotIn("paging_alias_manifest_generation", lock_failure)

    def test_aperture_resolver_validates_exact_activated_descriptor_and_live_cr3(self) -> None:
        block = PAGING_SPACE_SOURCE.split(
            "paging_aperture_table_resolver:", 1
        )[1].split("; Bind a verified aperture resolver", 1)[0]
        self.assertIn("call paging_root_set_validate_locked", block)
        self.assertIn("PAGING_ROOT_DESCRIPTOR.table_resolver", block)
        self.assertIn("PAGING_ROOT_DESCRIPTOR.resolver_cookie", block)
        self.assertIn("PAGING_ROOT_FLAG_VALID | PAGING_ROOT_FLAG_ACTIVE | PAGING_ROOT_FLAG_KERNEL_COVERED", block)
        self.assertIn("call paging_space_check_active_snapshot", block)
        self.assertIn("PAGING_SPACE_FLAG_RETIRING | PAGING_SPACE_FLAG_DESTROYED", block)
        self.assertIn("PAGING_SPACE_FLAG_EVER_ACTIVATED", block)
        post_registry = block.split(
            "call paging_aperture_registry_validate_internal", 1
        )[1].split(".apresolver_find:", 1)[0]
        self.assertNotIn("PAGING_SPACE_FLAG_EVER_ACTIVATED", post_registry)

    def test_activation_revalidates_bound_aperture_before_cr3_and_keeps_generation(self) -> None:
        block = ROOT_SET_SOURCE.split(
            "paging_root_set_activate_kernel_root:", 1
        )[1].split("; RDI=sealed root set, RSI=caller-owned", 1)[0]
        self.assertIn("call paging_aperture_validate_activation_locked", block)
        self.assertLess(
            block.index("call paging_aperture_validate_activation_locked"),
            block.index("mov cr3, rax"),
        )
        self.assertNotIn("inc qword [rbx + PAGING_ROOT_SET_INFO.generation]", block)
        self.assertIn("PAGING_ROOT_FLAG_VALID | PAGING_ROOT_FLAG_ACTIVE | PAGING_ROOT_FLAG_KERNEL_COVERED", block)

    def test_activation_aperture_validator_checks_exact_verified_tuple(self) -> None:
        block = PAGING_SPACE_SOURCE.split(
            "paging_aperture_validate_activation_locked:", 1
        )[1].split("; Bind a verified aperture resolver", 1)[0]
        for required in (
            "call paging_root_set_validate_locked",
            "PAGING_APERTURE_RESOLVER_BOUND",
            "PAGING_ROOT_DESCRIPTOR.table_resolver",
            "PAGING_ROOT_DESCRIPTOR.resolver_cookie",
            "PAGING_APERTURE_RESOLVER_CONTEXT.space_info",
            "PAGING_APERTURE_ROW_VERIFIED",
            "PAGING_APERTURE_ROW.root_set_generation",
            "PAGING_APERTURE_ROW.manifest_generation",
            "PAGING_APERTURE_ROW.capability",
            "paging_alias_manifest_hash",
            "paging_alias_manifest_count",
        ):
            self.assertIn(required, block)

    def test_activation_gate_preserves_original_table_owner_validation(self) -> None:
        block = PAGING_SPACE_SOURCE.split(
            "paging_aperture_validate_activation_locked:", 1
        )[1].split("; Bind a verified aperture resolver", 1)[0]
        self.assertIn("PAGING_ROOT_DESCRIPTOR.table_owner_validator", block)
        self.assertIn("PAGING_ROOT_DESCRIPTOR.owner_cookie", block)
        self.assertIn("paging_validate_uefi_table_owner", block)
        self.assertIn("jne .apact_invalid", block)

    def test_binder_cache_and_guard_storage_are_disjoint_from_full_root_inventory(self) -> None:
        block = PAGING_SPACE_SOURCE.split(
            "paging_aperture_bind_root_resolver:", 1
        )[1].split(".apbind_scan_failed:", 1)[0]
        guard = block.split(
            "; The guard context is mutable output", 1
        )[1].split("; The cache snapshot is read-only", 1)[0]
        cache = block.split(
            "; The cache snapshot is read-only", 1
        )[1].split("; Operation 4 reads the cache snapshot", 1)[0]
        root_header = """
    mov rdx, rbx
    mov ecx, PAGING_ROOT_SET_INFO_size
    call paging_space_ranges_disjoint
    cmp eax, 1
    jne .apbind_context
"""
        root_descriptors = """
    mov rdx, [rbx + PAGING_ROOT_SET_INFO.roots_pointer]
    mov ecx, [rbx + PAGING_ROOT_SET_INFO.capacity]
    imul rcx, PAGING_ROOT_DESCRIPTOR_size
    call paging_space_ranges_disjoint
    cmp eax, 1
    jne .apbind_context
"""
        for record in (guard, cache):
            self.assertEqual(record.count(root_header), 1)
            self.assertEqual(record.count(root_descriptors), 1)
        self.assertIn("mov rdi, [rsp + 88]", guard)
        self.assertIn("mov rdi, [rsp + 80]", cache)
        self.assertIn("cmp eax, 1\n    jne .apbind_context", guard)
        self.assertIn("cmp eax, 1\n    jne .apbind_context", cache)
        operation4 = block.split(
            "; Operation 4 reads the cache snapshot", 1
        )[1].split(".apbind_scan_failed:", 1)[0]
        self.assertIn("mov rdi, [rsp + 80]", operation4)
        self.assertIn("mov rdx, [rsp + 88]", operation4)
        self.assertIn("mov ecx, PAGING_ALIAS_GUARD_CONTEXT_size", operation4)
        self.assertIn("cmp eax, 1\n    jne .apbind_context", operation4)

    def test_activation_readiness_rejects_allocator_mutation_after_prepare(self) -> None:
        prepare = ADDRESS_SPACE_BUILD_SOURCE.split(
            "address_space_build_prepare_activation:", 1
        )[1]
        idempotent = prepare.split(".activation_idempotent:", 1)[1].split(
            ".activation_capture_error:", 1
        )[0]
        self.assertIn("PAGE_ALLOCATOR_INFO.generation", idempotent)
        self.assertIn("ADDRESS_SPACE_ACTIVATION_REPORT.allocator_generation", idempotent)
        self.assertIn(
            "cmp rdx, [r12 + ADDRESS_SPACE_ACTIVATION_REPORT.allocator_generation]",
            idempotent,
        )
        bind = ADDRESS_SPACE_BUILD_SOURCE.split(
            "address_space_build_bind_aperture_resolver:", 1
        )[1].split("address_space_build_prepare_activation:", 1)[0]
        self.assertIn("call paging_aperture_verify", bind)
        self.assertIn("call paging_aperture_bind_root_resolver", bind)
        self.assertIn("pre-activation", ADDRESS_SPACE_BUILD_ABI)
        self.assertIn("build-time authorization", ADDRESS_SPACE_BUILD_ABI)
        full_commit = PAGING_COMMIT_FULL_SOURCE.split(
            "paging_commit_map_4k_full:", 1
        )[1]
        reserve = PAGING_SPACE_SOURCE.split("paging_aperture_reserve:", 1)[1].split(
            "paging_aperture_release:", 1
        )[0]
        self.assertIn("PAGING_SPACE_FLAG_SEALED", reserve)
        authorize = PAGING_SPACE_SOURCE.split(
            "paging_aperture_authorize_commit:", 1
        )[1].split("paging_aperture_verify:", 1)[0]
        self.assertIn("PAGING_SPACE_FLAG_SEALED", authorize)
        self.assertIn("PAGING_SPACE_INFO.generation", authorize)
        prepare = ADDRESS_SPACE_BUILD_SOURCE.split(
            "address_space_build_prepare_activation:", 1
        )[1]
        self.assertIn("BOOT_MAP_INSTALL_INFO.allocator_generation", prepare)
        self.assertIn("ADDRESS_SPACE_BUILD_INFO.sealed_generation", prepare)
        self.assertIn(
            "cmp rdx, [rbp + ADDRESS_SPACE_BUILD_INFO.sealed_generation]",
            prepare,
        )
        self.assertIn("allocate_page", full_commit)
        allocate_callback = full_commit.index(
            "mov rax, [r14 + PAGING_TABLE_ALLOC_CONTEXT.allocate_page]"
        )
        self.assertLess(allocate_callback, full_commit.index("call rax", allocate_callback))


    def test_table_allocator_cookie_can_serve_as_reservation_scoped_journal(self) -> None:
        cookie = PAGE_ALLOCATOR_ABI.split(
            "struc PAGE_ALLOCATOR_TABLE_ALLOC_COOKIE", 1
        )[1].split("endstruc", 1)[0]
        for field in (
            ".allocator_info:",
            ".table_pages_pointer:",
            ".table_capacity:",
            ".table_count:",
            ".flags:",
            ".mutation_count:",
        ):
            self.assertIn(field, cookie)

        allocate = PAGE_ALLOCATOR_SOURCE.split(
            "page_allocator_mapping_table_allocate:", 1
        )[1].split("page_allocator_mapping_table_release:", 1)[0]
        self.assertIn("PAGE_ALLOCATOR_TABLE_ALLOC_COOKIE.table_count", allocate)
        self.assertIn("PAGE_ALLOCATOR_TABLE_ALLOC_COOKIE.table_pages_pointer", allocate)
        self.assertIn("inc dword [rbx + PAGE_ALLOCATOR_TABLE_ALLOC_COOKIE.table_count]", allocate)
        self.assertIn("call page_allocator_allocate", allocate)

        release = PAGE_ALLOCATOR_SOURCE.split(
            "page_allocator_mapping_table_release:", 1
        )[1].split("page_allocator_mapping_refresh_access:", 1)[0]
        self.assertIn("cmp [rdx + rcx * 8], rbp", release)
        self.assertIn("call page_allocator_release", release)
        self.assertIn("dec ecx", release)
        self.assertIn("mov [rbx + PAGE_ALLOCATOR_TABLE_ALLOC_COOKIE.table_count], ecx", release)
        self.assertIn("mov qword [rdx + rcx * 8], 0", release)

        # The full backend rolls back successful callbacks through the same
        # release cookie. Successful commits retain callback-appended entries,
        # so a dedicated cookie can persist across slot commits.
        full = PAGING_COMMIT_FULL_SOURCE.split(
            "paging_commit_map_4k_full:", 1
        )[1]
        self.assertIn("PAGING_TABLE_ALLOC_CONTEXT.release_cookie", full)
        self.assertIn("mov rdx, [r14 + PAGING_TABLE_ALLOC_CONTEXT.release_cookie]", full)
        self.assertIn("call rax", full)
        alloc_abi = PAGING_ABI.split(
            "struc PAGING_TABLE_ALLOC_CONTEXT", 1
        )[1].split("endstruc", 1)[0]
        self.assertIn(".allocate_cookie:", alloc_abi)
        self.assertIn(".release_cookie:", alloc_abi)


    def test_aperture_journal_capacity_covers_manifest_table_bound(self) -> None:
        self.assertIn("%define PAGE_ALLOCATOR_MAX_OWNERS      256", PAGE_ALLOCATOR_ABI)
        self.assertIn(
            "%define PAGE_ALLOCATOR_MAPPING_MAX_TABLES PAGE_ALLOCATOR_MAX_OWNERS",
            PAGE_ALLOCATOR_ABI,
        )
        self.assertIn(
            "%define PAGING_ALIAS_MANIFEST_MAX_TABLES    32768",
            (ROOT / "include/paging_alias_guard.inc").read_text(),
        )
        self.assertIn("%define PAGING_APERTURE_SIZE             0x10000000", APERTURE_ABI)

        allocate = PAGE_ALLOCATOR_SOURCE.split(
            "page_allocator_mapping_table_allocate:", 1
        )[1].split("page_allocator_mapping_table_release:", 1)[0]
        self.assertIn(
            "cmp eax, PAGE_ALLOCATOR_MAPPING_MAX_TABLES",
            allocate,
        )
        self.assertIn("ja .table_alloc_bad", allocate)

        # 32,768 sequential 4-KiB manifest slots occupy 128 MiB of the
        # 256-MiB aperture. At most 64 PT pages plus three intermediate
        # ancestors are needed with a five-level walk; the existing root is
        # already present. The 256-entry journal therefore has headroom.
        self.assertLessEqual(64 + 3, 256)




    def test_unwired_aperture_sidecars_fail_closed_and_follow_row_compaction(self) -> None:
        reserve = PAGING_SPACE_SOURCE.split(
            "paging_aperture_reserve:", 1
        )[1].split("paging_aperture_release:", 1)[0]
        self.assertIn("PAGING_APERTURE_BUILD_SIDECAR_size / 8", reserve)
        self.assertIn(".apreserve_sidecar_zero:", reserve)
        self.assertIn("jne .apreserve_registry", reserve)

        registry = PAGING_SPACE_SOURCE.split(
            "paging_aperture_registry_validate_internal:", 1
        )[1].split("paging_aperture_root_has_reservation:", 1)[0]
        self.assertIn(".apreg_sidecar_zero:", registry)
        self.assertIn("jne .apreg_invalid", registry)
        self.assertIn("PAGING_APERTURE_BUILD_SIDECAR_size / 8", registry)

        release = PAGING_SPACE_SOURCE.split(
            "paging_aperture_release:", 1
        )[1].split("SECTION .bss", 1)[0]
        self.assertIn("mov [rsp + 80], r15d", release)
        self.assertIn(".aprelease_sidecar_no_copy:", release)
        self.assertIn("PAGING_APERTURE_BUILD_SIDECAR_size / 8", release)
        self.assertIn("rep stosq", release)

        sidecar_move = release.split(
            ".aprelease_no_copy:", 1
        )[1].split(".aprelease_sidecar_no_copy:", 1)[0]
        self.assertIn("mov eax, [rsp + 80]", sidecar_move)
        self.assertIn("mov ecx, [rel paging_aperture_registry_count]", sidecar_move)
        self.assertIn("dec ecx", sidecar_move)
        self.assertIn("cmp eax, ecx", sidecar_move)
        self.assertIn("lea rdi, [rel paging_aperture_build_sidecars]", sidecar_move)
        self.assertIn("lea rsi, [rel paging_aperture_build_sidecars]", sidecar_move)
        self.assertIn("rep movsq", sidecar_move)

        sidecar_clear = release.split(
            ".aprelease_sidecar_no_copy:", 1
        )[1].split("dec dword [rel paging_aperture_registry_count]", 1)[0]
        self.assertIn("dec eax", sidecar_clear)
        self.assertIn("xor eax, eax", sidecar_clear)
        self.assertIn("rep stosq", sidecar_clear)

    def test_construction_sidecar_storage_abi_is_bounded_and_separate(self) -> None:
        self.assertIn("%define PAGING_APERTURE_SIDECAR_EMPTY 0", APERTURE_ABI)
        self.assertIn("%define PAGING_APERTURE_SIDECAR_BUILDING 1", APERTURE_ABI)
        self.assertIn("%define PAGING_APERTURE_SIDECAR_REVOKED 2", APERTURE_ABI)
        sidecar = APERTURE_ABI.split(
            "struc PAGING_APERTURE_BUILD_SIDECAR", 1
        )[1].split("endstruc", 1)[0]
        for field in (
            ".capability:", ".root_physical:", ".root_set_pointer:",
            ".build_context:", ".build_info:", ".build_sealed_generation:",
            ".space_info:", ".space_generation:", ".manifest_generation:",
            ".manifest_fingerprint:", ".manifest_hash:", ".journal_pointer:",
            ".journal_capacity:", ".journal_count:", ".allocate_callback:",
            ".release_callback:", ".allocate_cookie:", ".release_cookie:",
        ):
            self.assertIn(field, sidecar)
        self.assertIn("PAGING_APERTURE_BUILD_SIDECAR_size != 160", APERTURE_ABI)
        self.assertIn(
            "PAGING_APERTURE_MAX_RESERVATIONS * PAGING_APERTURE_BUILD_SIDECAR_size",
            PAGING_SPACE_SOURCE,
        )
        self.assertIn("zero until lifecycle code is wired", PAGING_SPACE_SOURCE)

    def test_construction_sidecar_preserves_bounded_aperture_row_abi(self) -> None:
        self.assertIn("%define PAGING_APERTURE_MAX_RESERVATIONS 16", APERTURE_ABI)
        row = APERTURE_ABI.split(
            "struc PAGING_APERTURE_ROW", 1
        )[1].split("endstruc", 1)[0]
        self.assertIn(".capability:", row)
        self.assertIn(".reserved:", row)
        self.assertIn("PAGING_APERTURE_ROW_size != 96", APERTURE_ABI)

        # The opaque capability remains an integer token in the row; the
        # build-authority sidecar must be separately indexed and bounded.
        self.assertIn("resq 1", row.split(".capability:", 1)[1].splitlines()[0])
        design = (ROOT / "docs/POST_HANDOFF_ROOT_RESOLVER_DESIGN.md").read_text()
        self.assertIn("parallel 16-entry sidecar array", design)
        self.assertIn("all-zero sidecar", design)
        self.assertIn("Token and root PA must both match", design)


    def test_sealed_manifest_refresh_rebuilds_without_unsealing_inventory(self) -> None:
        block = ALIAS_GUARD_SOURCE.split(
            "paging_alias_guard_callback:", 1
        )[1].split("; Read-only proof for registry claim/release callers", 1)[0]
        self.assertIn("cmp rdi, 5", block)
        self.assertIn(".begin_refresh_manifest:", block)
        self.assertIn("mov r10d, 5", block)
        self.assertIn("mov r11d, 1", block)
        self.assertIn("mov [rsp + AG_LOCAL_OPERATION], r10d", block)
        self.assertIn("cmp dword [rsp + AG_LOCAL_OPERATION], 5", block)
        refresh = block.split(".manifest_refresh_success:", 1)[1].split(
            ".inventory_validation_success:", 1
        )[0]
        self.assertIn("PAGING_ROOT_SET_FLAGS_REQUIRED", refresh)
        self.assertIn("PAGING_ROOT_SET_INFO.generation", refresh)
        self.assertIn("paging_alias_manifest_generation", refresh)
        self.assertIn("paging_alias_manifest_ready], 1", refresh)
        self.assertNotIn("PAGING_ROOT_SET_INFO.flags], PAGING_ROOT_SET_FLAGS_REQUIRED", refresh.split("mov dword [rel paging_alias_manifest_ready], 1", 1)[1])
        self.assertLess(block.index("call paging_global_lock_try_acquire"), block.index("mov dword [rel paging_alias_manifest_ready], 0"))
        self.assertLess(block.index(".root_loop_done:"), block.index(".manifest_refresh_success:"))
        self.assertIn("%define AG_LOCAL_FRAME    232", ALIAS_GUARD_SOURCE)
        self.assertIn("cmp dword [rsp + AG_LOCAL_OPERATION], 5", block)


    def test_boot_refreshes_manifest_after_candidate_registration_and_before_activation_preflight(self) -> None:
        root_init = ENTRY_SOURCE.index("call paging_root_set_init_active")
        initial_scan = ENTRY_SOURCE.index("mov edi, 3", root_init)
        candidate_build = ENTRY_SOURCE.index("call address_space_build_inactive", initial_scan)
        prepare = ENTRY_SOURCE.index("call address_space_build_prepare_activation", candidate_build)
        refresh = ENTRY_SOURCE.index("mov edi, 5", prepare)
        callback = ENTRY_SOURCE.index("call paging_alias_guard_callback", refresh)
        preflight = ENTRY_SOURCE.index("call paging_root_set_prepare_kernel_activation", callback)
        self.assertLess(initial_scan, candidate_build)
        self.assertLess(candidate_build, prepare)
        self.assertLess(prepare, refresh)
        self.assertLess(refresh, callback)
        self.assertLess(callback, preflight)


if __name__ == "__main__":
    unittest.main(verbosity=2)
