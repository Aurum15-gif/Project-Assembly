#!/usr/bin/env python3
"""Reference model for M182 firmware page-table manifest and alias validation."""
from __future__ import annotations

from dataclasses import dataclass, field, replace
import unittest
import re

from test_paging_alias_guard import Root, ScanError, _scan_root, minimal_root

from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
PAGING_SPACE_SOURCE = (ROOT / "kernel/mm/paging_space.asm").read_text()
PAGING_SOURCE = (ROOT / "kernel/mm/paging.asm").read_text()
ALIAS_GUARD_SOURCE = (ROOT / "kernel/mm/paging_alias_guard.asm").read_text()
PAGING_COMMIT_SOURCE = (ROOT / "kernel/mm/paging_commit.asm").read_text()
PAGING_COMMIT_FULL_SOURCE = (ROOT / "kernel/mm/paging_commit_full.asm").read_text()
PAGING_POLICY_SOURCE = (ROOT / "kernel/mm/paging_map_policy.asm").read_text()
ROOT_SET_SOURCE = (ROOT / "kernel/mm/paging_root_set.asm").read_text()
APERTURE_ABI = (ROOT / "include/paging_aperture.inc").read_text()
ADDRESS_SPACE_BUILD_SOURCE = (ROOT / "kernel/mm/address_space_build.asm").read_text()
ADDRESS_SPACE_BUILD_ABI = (ROOT / "include/address_space_build.inc").read_text()
BOOT_MAP_ABI = (ROOT / "include/boot_map.inc").read_text()
DIRECT_MAP_ABI = (ROOT / "include/direct_map.inc").read_text()
PAGE_ALLOCATOR_ABI = (ROOT / "include/page_allocator.inc").read_text()
PAGING_ABI = (ROOT / "include/paging.inc").read_text()
PAGING_ROOT_SET_ABI = (ROOT / "include/paging_root_set.inc").read_text()
PAGE_ALLOCATOR_SOURCE = (ROOT / "kernel/mm/page_allocator.asm").read_text()
PAGE_ACCESS_SOURCE = (ROOT / "kernel/mm/page_access.asm").read_text()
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


def validate_aperture_allocator_evidence(
    baseline_generation: int,
    current_generation: int,
    mutation_count: int,
    baseline_table_owner_pages: tuple[int, ...],
    current_table_owner_pages: tuple[int, ...],
    journal_pages: tuple[int, ...],
    reachable_table_pages: tuple[int, ...],
) -> bool:
    """Model Phase-B generation, owner-inventory, journal, and reachability proof.

    The callback counter accounts for every successful reservation-scoped
    allocate/release operation, while journal_pages contains only allocations
    still retained after any per-commit rollback.
    """
    if (
        type(baseline_generation) is not int
        or type(current_generation) is not int
        or type(mutation_count) is not int
    ):
        return False
    if not 0 < baseline_generation < U64_LIMIT:
        return False
    if not 0 <= current_generation < U64_LIMIT:
        return False
    if not 0 <= mutation_count <= 0xFFFFFFFF:
        return False
    if baseline_generation > U64_LIMIT - 1 - mutation_count:
        return False
    if current_generation != baseline_generation + mutation_count:
        return False

    inventories = (
        baseline_table_owner_pages,
        current_table_owner_pages,
        journal_pages,
        reachable_table_pages,
    )
    for pages in inventories:
        if type(pages) is not tuple:
            return False
        if any(
            type(pa) is not int
            or pa <= 0
            or pa & (PAGE - 1)
            or pa > U64_LIMIT - PAGE
            for pa in pages
        ):
            return False
        if len(set(pages)) != len(pages):
            return False

    baseline = set(baseline_table_owner_pages)
    current = set(current_table_owner_pages)
    journal = set(journal_pages)
    reachable = set(reachable_table_pages)
    if not baseline.issubset(current):
        return False
    # Every new page-table owner claim must be journaled, and every journal
    # entry must still be exclusively owned and reachable in this hierarchy.
    return current - baseline == journal == reachable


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
    phase_b_validated: bool = False
    phase_b_baseline_generation: int | None = None
    phase_b_mutation_count: int | None = None
    phase_b_proof_issued: bool = False
    phase_b_proof_consumed: bool = False
    phase_b_issued_proof: ApertureActivationReadinessProof | None = field(
        default=None, repr=False, compare=False
    )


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
    lifecycle.phase_b_validated = False
    lifecycle.phase_b_baseline_generation = None
    lifecycle.phase_b_mutation_count = None
    lifecycle.phase_b_proof_issued = False
    lifecycle.phase_b_issued_proof = None
    lifecycle.phase_b_proof_consumed = False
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


def finalize_aperture_build(
    lifecycle: ApertureLifecycle,
    baseline_generation: int,
    current_generation: int,
    mutation_count: int,
    baseline_table_owner_pages: tuple[int, ...],
    current_table_owner_pages: tuple[int, ...],
    journal_pages: tuple[int, ...],
    reachable_table_pages: tuple[int, ...],
) -> bool:
    """Publish READY only after slot verification and allocator evidence agree."""
    lifecycle.phase_b_validated = False
    lifecycle.phase_b_baseline_generation = None
    lifecycle.phase_b_mutation_count = None
    lifecycle.phase_b_proof_issued = False
    lifecycle.phase_b_issued_proof = None
    lifecycle.phase_b_proof_consumed = False
    if lifecycle.state != "verified":
        lifecycle.state = "failed"
        return False
    if not validate_aperture_allocator_evidence(
        baseline_generation,
        current_generation,
        mutation_count,
        baseline_table_owner_pages,
        current_table_owner_pages,
        journal_pages,
        reachable_table_pages,
    ):
        lifecycle.state = "failed"
        return False
    lifecycle.phase_b_baseline_generation = baseline_generation
    lifecycle.phase_b_mutation_count = mutation_count
    lifecycle.phase_b_validated = True
    lifecycle.state = "ready"
    return True


@dataclass
class TableAllocationJournal:
    """Reference model of the allocator callback cookie's persistent LIFO journal."""
    capacity: int = 256
    mutation_count: int = 0
    retained_pages: list[int] | None = None

    def __post_init__(self) -> None:
        if self.retained_pages is None:
            self.retained_pages = []

    def allocate(self, page_pa: int) -> bool:
        assert self.retained_pages is not None
        if self.mutation_count == 0xFFFFFFFF or len(self.retained_pages) >= self.capacity:
            return False
        if page_pa <= 0 or page_pa & (PAGE - 1) or page_pa in self.retained_pages:
            return False
        self.mutation_count += 1
        self.retained_pages.append(page_pa)
        return True

    def release(self, page_pa: int) -> bool:
        assert self.retained_pages is not None
        if self.mutation_count == 0xFFFFFFFF or not self.retained_pages:
            return False
        if self.retained_pages[-1] != page_pa:
            return False
        self.mutation_count += 1
        self.retained_pages.pop()
        return True


def commit_aperture_tables_model(
    journal: TableAllocationJournal,
    allocated_pages: tuple[int, ...],
    *,
    publication_succeeds: bool,
) -> bool:
    """Retain callback allocations only when the mapping transaction publishes."""
    before = tuple(journal.retained_pages or ())
    allocated: list[int] = []
    for page_pa in allocated_pages:
        if not journal.allocate(page_pa):
            rollback_ok = True
            for rollback_pa in reversed(allocated):
                if not journal.release(rollback_pa):
                    rollback_ok = False
            if rollback_ok:
                assert tuple(journal.retained_pages or ()) == before
            return False
        allocated.append(page_pa)
    if publication_succeeds:
        return True
    rollback_ok = True
    for rollback_pa in reversed(allocated):
        if not journal.release(rollback_pa):
            rollback_ok = False
    if rollback_ok:
        assert tuple(journal.retained_pages or ()) == before
    return False


def validate_aperture_build_extents(
    extents: tuple[tuple[int, int, int], ...],
    *,
    journal_pointer: int,
    journal_capacity: int,
) -> bool:
    """Preflight fixed and journal extents before dereferencing build records.

    Each fixed extent is (base, byte_length, required_alignment). Callers include
    registry rows, sidecars, request storage, and every retained object in the
    same set so overlap checks cover protected kernel storage as well.
    """
    if not isinstance(extents, tuple) or not extents:
        return False
    if type(journal_pointer) is not int or type(journal_capacity) is not int:
        return False
    if journal_capacity <= 0 or journal_capacity > 256:
        return False
    if journal_capacity > (U64_LIMIT - 1) // 8:
        return False
    journal_bytes = journal_capacity * 8
    all_extents = list(extents) + [(journal_pointer, journal_bytes, 8)]
    normalized: list[tuple[int, int]] = []
    for item in all_extents:
        if not isinstance(item, tuple) or len(item) != 3:
            return False
        base, length, alignment = item
        if any(type(value) is not int for value in item):
            return False
        if base <= 0 or length <= 0 or alignment <= 0:
            return False
        if alignment & (alignment - 1) or base % alignment:
            return False
        # A 64-bit ADD must not set carry: even an exclusive end of 2^64
        # is unrepresentable in the pointer arithmetic used by the assembly.
        if base >= U64_LIMIT or length > (U64_LIMIT - 1) - base:
            return False
        normalized.append((base, base + length))
    normalized.sort()
    return all(
        normalized[index - 1][1] <= normalized[index][0]
        for index in range(1, len(normalized))
    )


def validate_fresh_aperture_build_journal(journal: TableAllocationJournal) -> bool:
    """Require a zero-based persistent cookie before its allocator baseline is captured."""
    if not isinstance(journal, TableAllocationJournal):
        return False
    if type(journal.capacity) is not int or type(journal.mutation_count) is not int:
        return False
    if journal.capacity <= 0 or journal.capacity > 256:
        return False
    if journal.mutation_count != 0:
        return False
    if not isinstance(journal.retained_pages, list) or journal.retained_pages:
        return False
    return True


@dataclass(frozen=True)
class ApertureBuildSidecarModel:
    """Token-keyed construction binding; pointer-like fields use identity checks."""
    state: str
    capability: object
    root_pa: int
    root_set: object
    root_set_generation: int
    build_context: object
    build_info: object
    build_sealed_generation: int
    space_info: object
    space_context: object
    space_generation: int
    manifest_generation: int
    manifest_fingerprint: tuple[int, ...]
    manifest_hash: object
    manifest_count: int
    allocator_info: object
    allocator_generation: int
    allocate_callback: object
    release_callback: object
    allocate_cookie: object
    release_cookie: object
    journal: TableAllocationJournal
    journal_count: int
    journal_capacity: int


def validate_aperture_build_sidecar(
    sidecar: ApertureBuildSidecarModel,
    *,
    capability: object,
    root_pa: int,
    root_set: object,
    root_set_generation: int,
    build_context: object,
    build_info: object,
    build_sealed_generation: int,
    space_info: object,
    space_context: object,
    space_generation: int,
    manifest_generation: int,
    manifest_fingerprint: tuple[int, ...],
    manifest_hash: object,
    manifest_count: int,
    allocator_info: object,
    allocator_generation: int,
    allocate_callback: object,
    release_callback: object,
    callback_cookie: object,
    journal: TableAllocationJournal,
) -> bool:
    """Require the exact row/build/space/allocator/callback/journal binding."""
    if not isinstance(sidecar, ApertureBuildSidecarModel):
        return False
    if not isinstance(journal, TableAllocationJournal):
        return False
    if sidecar.state != "building":
        return False
    identity_pairs = (
        (sidecar.capability, capability),
        (sidecar.root_set, root_set),
        (sidecar.build_context, build_context),
        (sidecar.build_info, build_info),
        (sidecar.space_info, space_info),
        (sidecar.space_context, space_context),
        (sidecar.manifest_hash, manifest_hash),
        (sidecar.allocator_info, allocator_info),
        (sidecar.allocate_callback, allocate_callback),
        (sidecar.release_callback, release_callback),
        (sidecar.allocate_cookie, callback_cookie),
        (sidecar.release_cookie, callback_cookie),
        (sidecar.journal, journal),
    )
    if any(actual is not expected for actual, expected in identity_pairs):
        return False

    # Validate runtime types before len(), modulo, comparisons, or arithmetic:
    # this predicate is a fail-closed boundary, not a parser that may throw.
    numeric_fields = (
        sidecar.root_pa, sidecar.root_set_generation,
        sidecar.build_sealed_generation, sidecar.space_generation,
        sidecar.manifest_generation, sidecar.manifest_count,
        sidecar.allocator_generation, sidecar.journal_count,
        sidecar.journal_capacity, journal.capacity, journal.mutation_count,
    )
    if any(type(value) is not int for value in numeric_fields):
        return False
    expected_numeric_fields = (
        root_pa, root_set_generation, build_sealed_generation,
        space_generation, manifest_generation, manifest_count,
        allocator_generation,
    )
    if any(type(value) is not int for value in expected_numeric_fields):
        return False
    if (
        not isinstance(sidecar.manifest_fingerprint, tuple)
        or not isinstance(manifest_fingerprint, tuple)
    ):
        return False
    retained_pages = journal.retained_pages
    if not isinstance(retained_pages, list):
        return False

    generations = (
        sidecar.root_pa, sidecar.root_set_generation,
        sidecar.build_sealed_generation, sidecar.space_generation,
        sidecar.manifest_generation, sidecar.manifest_count,
        sidecar.allocator_generation,
    )
    if any(value <= 0 or value >= U64_LIMIT for value in generations):
        return False
    if (
        sidecar.root_pa != root_pa
        or sidecar.root_pa % PAGE
        or sidecar.root_pa + PAGE >= U64_LIMIT
        or sidecar.root_set_generation != root_set_generation
        or sidecar.build_sealed_generation != build_sealed_generation
        or sidecar.space_generation != space_generation
        or sidecar.manifest_generation != manifest_generation
        or sidecar.manifest_fingerprint != manifest_fingerprint
        or sidecar.manifest_count != manifest_count
        or sidecar.allocator_generation != allocator_generation
        or sidecar.allocator_generation != sidecar.build_sealed_generation
        or sidecar.manifest_count != len(sidecar.manifest_fingerprint)
        or not sidecar.manifest_fingerprint
        or sidecar.journal_capacity != journal.capacity
        or sidecar.journal_capacity <= 0
        or sidecar.journal_capacity > 256
        or journal.mutation_count < 0
        or journal.mutation_count > 0xFFFFFFFF
        # The sidecar count is the last successfully published journal
        # length. Allocator callbacks may temporarily append uncommitted pages;
        # the final construction gate reconciles the complete live journal.
        or sidecar.journal_count > len(retained_pages)
        or len(retained_pages) > sidecar.journal_capacity
    ):
        return False

    def valid_page(page: object) -> bool:
        return (
            type(page) is int
            and 0 < page < U64_LIMIT
            and page % PAGE == 0
            and page + PAGE < U64_LIMIT
        )

    if (
        any(not valid_page(page) for page in sidecar.manifest_fingerprint)
        or len(set(sidecar.manifest_fingerprint)) != len(sidecar.manifest_fingerprint)
        or any(not valid_page(page) for page in retained_pages)
        or len(set(retained_pages)) != len(retained_pages)
    ):
        return False
    return True

def validate_aperture_allocator_generation_delta(
    baseline_generation: int,
    current_generation: int,
    journal: TableAllocationJournal,
) -> bool:
    """Reconcile allocator generation with every successful cookie callback."""
    if not isinstance(journal, TableAllocationJournal):
        return False
    if (
        type(baseline_generation) is not int
        or type(current_generation) is not int
        or type(journal.mutation_count) is not int
    ):
        return False
    if not (0 < baseline_generation < U64_LIMIT):
        return False
    if not (0 < current_generation < U64_LIMIT):
        return False
    if not (0 <= journal.mutation_count <= 0xFFFFFFFF):
        return False
    expected = baseline_generation + journal.mutation_count
    if expected >= U64_LIMIT:
        return False
    return current_generation == expected


def validate_aperture_activation_generation_handoff(
    build_sealed_generation: int,
    boot_map_generation: int,
    readiness_baseline_generation: int,
    mutation_count: int,
    allocator_generation_before_seal: int,
    allocator_generation_after_seal: int,
) -> bool:
    """Preserve the build baseline while proving a stable post-construction handoff."""
    values = (
        build_sealed_generation,
        boot_map_generation,
        readiness_baseline_generation,
        mutation_count,
        allocator_generation_before_seal,
        allocator_generation_after_seal,
    )
    if any(type(value) is not int for value in values):
        return False
    if any(value <= 0 or value >= U64_LIMIT for value in values[:3]):
        return False
    if not (0 <= mutation_count <= 0xFFFFFFFF):
        return False
    if any(value <= 0 or value >= U64_LIMIT for value in values[4:]):
        return False
    if not (
        build_sealed_generation
        == boot_map_generation
        == readiness_baseline_generation
    ):
        return False
    expected = readiness_baseline_generation + mutation_count
    if expected >= U64_LIMIT:
        return False
    return (
        allocator_generation_before_seal == expected
        and allocator_generation_after_seal == allocator_generation_before_seal
    )


@dataclass
class ApertureActivationReadinessProof:
    """One-shot Phase-B proof; consumption models the kernel activation handoff."""
    build_sealed_generation: int
    mutation_count: int
    ready: bool = True
    consumed: bool = False
    issuer: ApertureLifecycle | None = field(default=None, repr=False, compare=False)


def issue_aperture_activation_readiness(
    lifecycle: ApertureLifecycle,
    build_sealed_generation: int,
    boot_map_generation: int,
    readiness_baseline_generation: int,
    mutation_count: int,
    allocator_generation_before_seal: int,
    allocator_generation_after_seal: int,
) -> ApertureActivationReadinessProof | None:
    """Issue only after Phase-B slot and allocator evidence reached READY."""
    if (
        lifecycle.state != "ready"
        or lifecycle.phase_b_validated is not True
        or lifecycle.phase_b_baseline_generation != build_sealed_generation
        or lifecycle.phase_b_mutation_count != mutation_count
        or lifecycle.phase_b_proof_issued is not False
    ):
        return None
    if not validate_aperture_activation_generation_handoff(
        build_sealed_generation,
        boot_map_generation,
        readiness_baseline_generation,
        mutation_count,
        allocator_generation_before_seal,
        allocator_generation_after_seal,
    ):
        return None
    proof = ApertureActivationReadinessProof(
        build_sealed_generation, mutation_count, issuer=lifecycle
    )
    lifecycle.phase_b_proof_issued = True
    lifecycle.phase_b_issued_proof = proof
    lifecycle.phase_b_proof_consumed = False
    return proof


def consume_aperture_activation_readiness(
    proof: ApertureActivationReadinessProof,
    boot_map_generation: int,
    allocator_generation_before_seal: int,
    allocator_generation_after_seal: int,
) -> bool:
    if type(proof.ready) is not bool or type(proof.consumed) is not bool:
        return False
    issuer = proof.issuer
    if (
        not isinstance(issuer, ApertureLifecycle)
        or issuer.state != "ready"
        or issuer.phase_b_validated is not True
        or issuer.phase_b_proof_issued is not True
        or issuer.phase_b_proof_consumed is not False
        or issuer.phase_b_baseline_generation != proof.build_sealed_generation
        or issuer.phase_b_mutation_count != proof.mutation_count
        or issuer.phase_b_issued_proof is not proof
    ):
        return False
    if not proof.ready or proof.consumed:
        return False
    if not validate_aperture_activation_generation_handoff(
        proof.build_sealed_generation,
        boot_map_generation,
        proof.build_sealed_generation,
        proof.mutation_count,
        allocator_generation_before_seal,
        allocator_generation_after_seal,
    ):
        return False
    # Consume only after all evidence, including the post-seal stability check,
    # has passed. A failed attempt leaves the proof available for diagnosis,
    # but it cannot authorize a successful handoff.
    proof.consumed = True
    issuer.phase_b_proof_consumed = True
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
    def test_phase_b_reconciles_allocator_generation_with_cumulative_callbacks(self) -> None:
        journal = TableAllocationJournal(capacity=16)
        baseline = 40
        self.assertTrue(validate_aperture_allocator_generation_delta(
            baseline, baseline, journal
        ))

        # A failed mapping transaction can allocate and release pages. The
        # retained inventory returns to its original size, but both allocator
        # generation and cumulative mutation_count must retain those events.
        self.assertFalse(commit_aperture_tables_model(
            journal, (0x7000, 0x8000), publication_succeeds=False
        ))
        self.assertEqual(journal.retained_pages, [])
        self.assertEqual(journal.mutation_count, 4)
        self.assertTrue(validate_aperture_allocator_generation_delta(
            baseline, baseline + 4, journal
        ))
        self.assertFalse(validate_aperture_allocator_generation_delta(
            baseline, baseline + 3, journal
        ))
        self.assertFalse(validate_aperture_allocator_generation_delta(
            baseline, baseline + 5, journal
        ))
        self.assertFalse(validate_aperture_allocator_generation_delta(
            baseline, baseline + 4, TableAllocationJournal(capacity=16)
        ))
        self.assertFalse(validate_aperture_allocator_generation_delta(
            U64_LIMIT - 2, U64_LIMIT - 1, journal
        ))
        malformed = TableAllocationJournal(capacity=16)
        malformed.mutation_count = True
        self.assertFalse(validate_aperture_allocator_generation_delta(
            baseline, baseline + 1, malformed
        ))

    def test_build_reservation_requires_fresh_callback_cookie_baseline(self) -> None:
        fresh = TableAllocationJournal(capacity=256)
        self.assertTrue(validate_fresh_aperture_build_journal(fresh))

        # The sidecar stores the allocator generation baseline, not a separate
        # mutation-counter baseline. Requiring zero here makes Phase-B's
        # baseline + cumulative-mutation equation unambiguous.
        mutated_then_empty = TableAllocationJournal(capacity=256)
        self.assertTrue(mutated_then_empty.allocate(0x7000))
        self.assertTrue(mutated_then_empty.release(0x7000))
        self.assertEqual(mutated_then_empty.retained_pages, [])
        self.assertEqual(mutated_then_empty.mutation_count, 2)
        self.assertFalse(validate_fresh_aperture_build_journal(mutated_then_empty))

        self.assertFalse(validate_fresh_aperture_build_journal(
            TableAllocationJournal(capacity=0)
        ))
        self.assertFalse(validate_fresh_aperture_build_journal(
            TableAllocationJournal(capacity=257)
        ))
        malformed = TableAllocationJournal(capacity=16)
        malformed.mutation_count = True
        self.assertFalse(validate_fresh_aperture_build_journal(malformed))
        malformed = TableAllocationJournal(capacity=16)
        malformed.retained_pages = None
        self.assertFalse(validate_fresh_aperture_build_journal(malformed))

    def test_build_sidecar_extent_preflight_rejects_wrap_and_aliases(self) -> None:
        fixed = (
            (0x10000, 184, 8),   # selected sidecar
            (0x20000, 96, 8),    # selected registry row
            (0x30000, 168, 8),   # immutable request
            (0x40000, 80, 8),    # build context
            (0x50000, 32, 8),    # build info
            (0x60000, 64, 8),    # paging-space info
            (0x70000, 80, 8),    # paging-space context
            (0x80000, 72, 8),    # allocator info
            (0x90000, 32, 8),    # paired callback cookie
        )
        self.assertTrue(validate_aperture_build_extents(
            fixed, journal_pointer=0xA0000, journal_capacity=16
        ))
        self.assertFalse(validate_aperture_build_extents(
            fixed, journal_pointer=0x90010, journal_capacity=16
        ))
        self.assertFalse(validate_aperture_build_extents(
            fixed, journal_pointer=U64_LIMIT - 8, journal_capacity=2
        ))
        # The exact boundary also carries: an exclusive end equal to 2^64
        # cannot be represented by the validator's 64-bit ADD sequence.
        self.assertFalse(validate_aperture_build_extents(
            fixed, journal_pointer=U64_LIMIT - 128, journal_capacity=16
        ))
        self.assertFalse(validate_aperture_build_extents(
            fixed, journal_pointer=0xA0001, journal_capacity=16
        ))
        self.assertFalse(validate_aperture_build_extents(
            fixed + ((0xA0000, 16, 8),),
            journal_pointer=0xA0000, journal_capacity=16
        ))
        self.assertFalse(validate_aperture_build_extents(
            fixed, journal_pointer=0xA0000, journal_capacity=257
        ))
        self.assertFalse(validate_aperture_build_extents(
            fixed + ((0x10000, 8, 8),),
            journal_pointer=0xA0000, journal_capacity=16
        ))
        self.assertFalse(validate_aperture_build_extents(
            fixed + ((0xB0000, 32, 3),),
            journal_pointer=0xA0000, journal_capacity=16
        ))
        # The predicate is a fail-closed boundary: booleans are not
        # accepted as integers, and malformed extent tuples never raise.
        for malformed_extents in (
            (),
            ((True, 8, 8),),
            ((0xB0000, False, 8),),
            ((0xB0000, 32, 0),),
            ((0xB0000, 32, 8, 1),),
            ((0, 32, 8),),
        ):
            self.assertFalse(validate_aperture_build_extents(
                malformed_extents,
                journal_pointer=0xA0000,
                journal_capacity=16,
            ))
        self.assertFalse(validate_aperture_build_extents(
            fixed, journal_pointer=True, journal_capacity=16
        ))
        self.assertFalse(validate_aperture_build_extents(
            fixed, journal_pointer=0xA0000, journal_capacity=True
        ))

    def test_build_sidecar_requires_exact_token_identity_and_paired_cookie(self) -> None:
        token, root_set, build_context, build_info = object(), object(), object(), object()
        space_info, space_context, manifest_hash, allocator_info = object(), object(), object(), object()
        allocate_callback, release_callback = object(), object()
        cookie = object()
        journal = TableAllocationJournal(capacity=16)
        manifest = (0x2000, 0x5000)
        sidecar = ApertureBuildSidecarModel(
            state="building", capability=token, root_pa=0x1000,
            root_set=root_set, root_set_generation=4,
            build_context=build_context, build_info=build_info,
            build_sealed_generation=22, space_info=space_info,
            space_context=space_context, space_generation=7, manifest_generation=9,
            manifest_fingerprint=manifest, manifest_hash=manifest_hash,
            manifest_count=2, allocator_info=allocator_info,
            allocator_generation=22, allocate_callback=allocate_callback,
            release_callback=release_callback, allocate_cookie=cookie,
            release_cookie=cookie, journal=journal, journal_count=0, journal_capacity=16,
        )
        args = dict(
            capability=token, root_pa=0x1000, root_set=root_set,
            root_set_generation=4, build_context=build_context,
            build_info=build_info, build_sealed_generation=22,
            space_info=space_info, space_context=space_context,
            space_generation=7, manifest_generation=9, manifest_fingerprint=manifest,
            manifest_hash=manifest_hash, manifest_count=2,
            allocator_info=allocator_info, allocator_generation=22,
            allocate_callback=allocate_callback,
            release_callback=release_callback, callback_cookie=cookie,
            journal=journal,
        )
        self.assertTrue(validate_aperture_build_sidecar(sidecar, **args))
        journal_live = TableAllocationJournal(capacity=16)
        self.assertTrue(journal_live.allocate(0x7000))
        live_args = dict(args, journal=journal_live)
        # A callback may have appended an allocation before the mapping
        # transaction publishes and advances the committed sidecar count.
        self.assertTrue(validate_aperture_build_sidecar(sidecar, **live_args))
        committed = replace(sidecar, journal=journal_live, journal_count=1)
        self.assertTrue(validate_aperture_build_sidecar(committed, **live_args))
        self.assertFalse(validate_aperture_build_sidecar(
            replace(committed, journal_count=2), **live_args
        ))
        self.assertFalse(validate_aperture_build_sidecar(
            replace(sidecar, capability=object()), **args
        ))
        self.assertFalse(validate_aperture_build_sidecar(
            replace(sidecar, build_sealed_generation=21), **args
        ))
        self.assertFalse(validate_aperture_build_sidecar(
            replace(sidecar, allocator_generation=23), **args
        ))
        self.assertFalse(validate_aperture_build_sidecar(
            replace(sidecar, manifest_fingerprint=(0x2000,)), **args
        ))
        self.assertFalse(validate_aperture_build_sidecar(
            replace(sidecar, release_cookie=object()), **args
        ))
        self.assertFalse(validate_aperture_build_sidecar(
            replace(sidecar, root_set=object()), **args
        ))
        self.assertFalse(validate_aperture_build_sidecar(
            replace(sidecar, space_generation=8), **args
        ))
        self.assertFalse(validate_aperture_build_sidecar(
            replace(sidecar, space_context=object()), **args
        ))
        self.assertFalse(validate_aperture_build_sidecar(
            replace(sidecar, allocator_info=object()), **args
        ))
        self.assertFalse(validate_aperture_build_sidecar(
            replace(sidecar, allocate_callback=object()), **args
        ))
        self.assertFalse(validate_aperture_build_sidecar(
            replace(sidecar, allocate_cookie=object()), **args
        ))
        self.assertFalse(validate_aperture_build_sidecar(
            replace(sidecar, journal=TableAllocationJournal()), **args
        ))
        self.assertFalse(validate_aperture_build_sidecar(
            replace(sidecar, state="revoked"), **args
        ))
        self.assertFalse(validate_aperture_build_sidecar(
            replace(sidecar, root_pa=0x1001), **args
        ))
        bool_generation_sidecar = replace(sidecar, root_set_generation=1)
        self.assertFalse(validate_aperture_build_sidecar(
            bool_generation_sidecar,
            **dict(args, root_set_generation=True)
        ))
        bool_manifest_count_sidecar = replace(
            sidecar, manifest_fingerprint=(0x2000,), manifest_count=1
        )
        self.assertFalse(validate_aperture_build_sidecar(
            bool_manifest_count_sidecar,
            **dict(
                args,
                manifest_fingerprint=(0x2000,),
                manifest_count=True,
            )
        ))
        self.assertFalse(validate_aperture_build_sidecar(
            replace(sidecar, manifest_fingerprint=(0x2000, 0x2000)), **args
        ))
        self.assertFalse(validate_aperture_build_sidecar(
            replace(sidecar, manifest_fingerprint=(0x2000, 0x5001)), **args
        ))
        self.assertFalse(validate_aperture_build_sidecar(
            replace(sidecar, manifest_fingerprint=(0x2000, U64_LIMIT)), **args
        ))
        # An exclusive page end of exactly 2^64 is not representable
        # by the 64-bit ADD checks used by the production boundary.
        top_page = U64_LIMIT - PAGE
        top_root = replace(sidecar, root_pa=top_page)
        self.assertFalse(validate_aperture_build_sidecar(
            top_root, **dict(args, root_pa=top_page)
        ))
        top_manifest = replace(
            sidecar, manifest_fingerprint=(top_page,), manifest_count=1
        )
        self.assertFalse(validate_aperture_build_sidecar(
            top_manifest,
            **dict(args, manifest_fingerprint=(top_page,), manifest_count=1)
        ))
        top_journal = TableAllocationJournal(capacity=16)
        top_journal.retained_pages = [top_page]
        top_journal_sidecar = replace(
            sidecar, journal=top_journal, journal_count=1
        )
        self.assertFalse(validate_aperture_build_sidecar(
            top_journal_sidecar, **dict(args, journal=top_journal)
        ))
        malformed_counter = TableAllocationJournal(capacity=16)
        malformed_counter.mutation_count = -1
        self.assertFalse(validate_aperture_build_sidecar(
            replace(sidecar, journal=malformed_counter),
            **dict(args, journal=malformed_counter)
        ))
        malformed_counter.mutation_count = 0x100000000
        self.assertFalse(validate_aperture_build_sidecar(
            replace(sidecar, journal=malformed_counter),
            **dict(args, journal=malformed_counter)
        ))
        malformed_counter.mutation_count = True
        self.assertFalse(validate_aperture_build_sidecar(
            replace(sidecar, journal=malformed_counter),
            **dict(args, journal=malformed_counter)
        ))
        missing_journal_storage = TableAllocationJournal(capacity=16)
        missing_journal_storage.retained_pages = None
        self.assertFalse(validate_aperture_build_sidecar(
            replace(sidecar, journal=missing_journal_storage),
            **dict(args, journal=missing_journal_storage)
        ))
        malformed_journal = TableAllocationJournal(capacity=16)
        malformed_journal.retained_pages = [0x7001]
        malformed_args = dict(args, journal=malformed_journal)
        self.assertFalse(validate_aperture_build_sidecar(
            replace(sidecar, journal=malformed_journal, journal_count=1),
            **malformed_args
        ))
        duplicate_journal = TableAllocationJournal(capacity=16)
        duplicate_journal.retained_pages = [0x7000, 0x7000]
        duplicate_args = dict(args, journal=duplicate_journal)
        self.assertFalse(validate_aperture_build_sidecar(
            replace(sidecar, journal=duplicate_journal, journal_count=2),
            **duplicate_args
        ))
        self.assertFalse(validate_aperture_build_sidecar(
            replace(sidecar, allocator_generation=U64_LIMIT), **args
        ))
        # Malformed runtime values must fail closed without leaking TypeError.
        for malformed in (
            replace(sidecar, root_pa=None),
            replace(sidecar, root_pa="4096"),
            replace(sidecar, manifest_count=None),
            replace(sidecar, journal_count="0"),
            replace(sidecar, journal_capacity=None),
            replace(sidecar, manifest_fingerprint=None),
            replace(sidecar, manifest_fingerprint=(None,)),
        ):
            self.assertFalse(validate_aperture_build_sidecar(malformed, **args))
        self.assertFalse(validate_aperture_build_sidecar(
            sidecar, **dict(args, journal=None)
        ))
        bad_capacity_journal = TableAllocationJournal(capacity=16)
        bad_capacity_journal.capacity = None
        bad_capacity_args = dict(args, journal=bad_capacity_journal)
        self.assertFalse(validate_aperture_build_sidecar(
            replace(sidecar, journal=bad_capacity_journal), **bad_capacity_args
        ))
        bad_pages_journal = TableAllocationJournal(capacity=16)
        bad_pages_journal.retained_pages = "not-a-page-list"
        bad_pages_args = dict(args, journal=bad_pages_journal)
        self.assertFalse(validate_aperture_build_sidecar(
            replace(sidecar, journal=bad_pages_journal, journal_count=1),
            **bad_pages_args
        ))

    def test_persistent_table_journal_commit_and_lifo_rollback(self) -> None:
        journal = TableAllocationJournal(capacity=8)
        self.assertTrue(commit_aperture_tables_model(
            journal, (0x1000, 0x2000, 0x3000), publication_succeeds=True
        ))
        self.assertEqual(journal.retained_pages, [0x1000, 0x2000, 0x3000])
        self.assertEqual(journal.mutation_count, 3)

        # A later failed slot commit must release only its own new pages,
        # in reverse order, without discarding prior successful slot pages.
        self.assertFalse(commit_aperture_tables_model(
            journal, (0x4000, 0x5000), publication_succeeds=False
        ))
        self.assertEqual(journal.retained_pages, [0x1000, 0x2000, 0x3000])
        self.assertEqual(journal.mutation_count, 7)

        # Partial allocation failure also unwinds every page already claimed.
        self.assertFalse(commit_aperture_tables_model(
            journal, (0x6000, 0x7000, 0x8000, 0x9000, 0xA000,
                      0xB000, 0xC000, 0xD000, 0xE000, 0xF000),
            publication_succeeds=True,
        ))
        self.assertEqual(journal.retained_pages, [0x1000, 0x2000, 0x3000])
        self.assertEqual(journal.mutation_count, 17)

    def test_full_commit_rollback_attempts_all_releases_after_failure(self) -> None:
        rollback = PAGING_COMMIT_FULL_SOURCE.split(
            ".full_rollback_loop:", 1
        )[1].split(".full_rollback_done:", 1)[0]
        self.assertIn("dec dword [rsp + FULL_LOCAL_ALLOC_COUNT]", rollback)
        self.assertIn("PAGING_TABLE_ALLOC_CONTEXT.release_cookie", rollback)
        self.assertIn("PAGING_TABLE_ALLOC_CONTEXT.release_page", rollback)
        self.assertIn("call rax", rollback)
        self.assertIn("cmp eax, 1", rollback)
        self.assertIn("je .full_rollback_loop", rollback)
        self.assertIn("mov dword [rsp + FULL_LOCAL_ROLLBACK_FAIL], 1", rollback)
        self.assertIn("jmp .full_rollback_loop", rollback)
        self.assertNotIn("je .full_unlock_failure", rollback)

    def test_persistent_journal_keeps_unreleased_pages_after_saturation(self) -> None:
        journal = TableAllocationJournal(capacity=4, mutation_count=0xFFFFFFFD)
        self.assertFalse(commit_aperture_tables_model(
            journal, (0x1000, 0x2000), publication_succeeds=False
        ))
        self.assertEqual(journal.mutation_count, 0xFFFFFFFF)
        # The real full-commit rollback attempts both releases. Saturation
        # rejects each one, so both still-owned, unlinked pages remain journaled.
        self.assertEqual(journal.retained_pages, [0x1000, 0x2000])

    def test_persistent_table_journal_rejects_non_lifo_release_and_saturation(self) -> None:
        journal = TableAllocationJournal(capacity=2)
        self.assertTrue(journal.allocate(0x1000))
        self.assertTrue(journal.allocate(0x2000))
        self.assertFalse(journal.release(0x1000))
        self.assertEqual(journal.retained_pages, [0x1000, 0x2000])
        self.assertEqual(journal.mutation_count, 2)
        journal.mutation_count = 0xFFFFFFFF
        self.assertFalse(journal.allocate(0x3000))
        self.assertFalse(journal.release(0x2000))
        self.assertEqual(journal.retained_pages, [0x1000, 0x2000])

    def test_activation_handoff_preserves_build_baseline_and_freezes_final_generation(self) -> None:
        # Two aperture allocations advance the live allocator from the build
        # seal, but do not rewrite the original boot-map/build generation.
        self.assertTrue(validate_aperture_activation_generation_handoff(
            40, 40, 40, 2, 42, 42
        ))
        self.assertFalse(validate_aperture_activation_generation_handoff(
            40, 41, 40, 2, 42, 42
        ))  # boot map no longer matches the build seal
        self.assertFalse(validate_aperture_activation_generation_handoff(
            40, 40, 41, 2, 43, 43
        ))  # readiness baseline was silently rebased
        self.assertFalse(validate_aperture_activation_generation_handoff(
            40, 40, 40, 2, 41, 41
        ))  # unexplained missing allocator mutations
        self.assertFalse(validate_aperture_activation_generation_handoff(
            40, 40, 40, 2, 42, 43
        ))  # allocator changed inside the activation seal window
        self.assertFalse(validate_aperture_activation_generation_handoff(
            40, 40, 40, 2, 42, 41
        ))  # generation cannot move backwards
        self.assertFalse(validate_aperture_activation_generation_handoff(
            U64_LIMIT - 1, U64_LIMIT - 1, U64_LIMIT - 1, 1, 1, 1
        ))  # generation addition would wrap
        self.assertFalse(validate_aperture_activation_generation_handoff(
            True, 40, 40, 0, 40, 40
        ))  # bool is not a generation

    def test_activation_readiness_proof_is_issued_only_after_phase_b_and_consumed_once(self) -> None:
        lifecycle = ApertureLifecycle(
            ApertureReservation(0x1000, 9, 0x10000000, 1, (), object()),
            (),
        )
        # A caller cannot mint proof by changing the public lifecycle label.
        lifecycle.state = "ready"
        self.assertIsNone(issue_aperture_activation_readiness(
            lifecycle, 40, 40, 40, 2, 42, 42
        ))
        lifecycle.state = "building"
        self.assertTrue(verify_aperture_slots(lifecycle, (), {}))
        self.assertTrue(finalize_aperture_build(
            lifecycle, 40, 42, 2, (), (0x2000, 0x3000),
            (0x2000, 0x3000), (0x2000, 0x3000),
        ))
        # A rejected attempt must not consume the one-shot issuance slot.
        self.assertIsNone(issue_aperture_activation_readiness(
            lifecycle, 40, 41, 40, 2, 42, 42
        ))
        self.assertFalse(lifecycle.phase_b_proof_issued)
        proof = issue_aperture_activation_readiness(
            lifecycle, 40, 40, 40, 2, 42, 42
        )
        self.assertIsNotNone(proof)
        assert proof is not None
        # Issuance itself is one-shot: callers cannot mint parallel proof
        # objects from the same finalized Phase-B lifecycle.
        self.assertIsNone(issue_aperture_activation_readiness(
            lifecycle, 40, 40, 40, 2, 42, 42
        ))
        # A caller-created proof with matching public values is not issued authority.
        forged = ApertureActivationReadinessProof(40, 2)
        self.assertFalse(consume_aperture_activation_readiness(forged, 40, 42, 42))
        self.assertFalse(forged.consumed)
        self.assertIs(proof.issuer, lifecycle)
        self.assertIs(lifecycle.phase_b_issued_proof, proof)
        # Mutating public proof fields cannot rewrite the issuer's Phase-B evidence.
        proof.mutation_count += 1
        self.assertFalse(consume_aperture_activation_readiness(proof, 40, 42, 42))
        self.assertFalse(proof.consumed)
        proof.mutation_count -= 1
        # Failed consumption evidence must not burn the one-shot proof.
        self.assertFalse(consume_aperture_activation_readiness(proof, 41, 42, 42))
        self.assertFalse(proof.consumed)
        self.assertFalse(consume_aperture_activation_readiness(proof, 40, 42, 43))
        self.assertFalse(proof.consumed)
        self.assertTrue(consume_aperture_activation_readiness(proof, 40, 42, 42))
        self.assertTrue(proof.consumed)
        # Resetting the caller-visible flag cannot reset the issuer's one-shot state.
        proof.consumed = False
        self.assertFalse(consume_aperture_activation_readiness(proof, 40, 42, 42))
        self.assertTrue(lifecycle.phase_b_proof_consumed)

        self.assertIsNone(issue_aperture_activation_readiness(
            lifecycle, 40, 41, 40, 2, 42, 42
        ))
        self.assertIsNone(issue_aperture_activation_readiness(
            lifecycle, 40, 40, 40, 2, 42, 43
        ))
        lifecycle.phase_b_mutation_count = 1
        self.assertIsNone(issue_aperture_activation_readiness(
            lifecycle, 40, 40, 40, 2, 42, 42
        ))
        revoked = ApertureActivationReadinessProof(40, 2, ready=False)
        self.assertFalse(consume_aperture_activation_readiness(revoked, 40, 42, 42))
        self.assertFalse(revoked.consumed)

    def test_phase_b_readiness_requires_slot_verification_and_allocator_evidence(self) -> None:
        manifest = (0x2000, 0x3000)
        aliases = build_aperture_alias_plan(manifest, 0xFFFF800000000000, 48)
        reservation = reserve_aperture_model(
            0x1000, 9, manifest, aliases, 0xFFFF800000000000
        )
        self.assertIsNotNone(reservation)
        assert reservation is not None
        lifecycle = ApertureLifecycle(reservation, manifest)
        self.assertTrue(begin_aperture_build(
            lifecycle, reservation.token, 0x1000, 9, manifest
        ))
        mappings = {
            item.virtual_page: (
                item.physical_page, (True, True, False, True, "WB")
            )
            for item in aliases
        }
        self.assertTrue(verify_aperture_slots(lifecycle, manifest, mappings))
        baseline_tables = (0x1000, 0x2000)
        retained = (0x3000, 0x4000)
        self.assertFalse(finalize_aperture_build(
            lifecycle, 40, 43, 4, baseline_tables,
            baseline_tables + retained, retained, retained,
        ))
        self.assertEqual(lifecycle.state, "failed")

        lifecycle = ApertureLifecycle(reservation, manifest)
        self.assertTrue(begin_aperture_build(
            lifecycle, reservation.token, 0x1000, 9, manifest
        ))
        self.assertTrue(verify_aperture_slots(lifecycle, manifest, mappings))
        self.assertTrue(finalize_aperture_build(
            lifecycle, 40, 44, 4, baseline_tables,
            baseline_tables + retained, retained, retained,
        ))
        self.assertEqual(lifecycle.state, "ready")
        self.assertFalse(finalize_aperture_build(
            lifecycle, 40, 44, 4, baseline_tables,
            baseline_tables + retained, retained, retained,
        ))
        self.assertEqual(lifecycle.state, "failed")

    def test_phase_b_finalization_resets_prior_proof_consumption_state(self) -> None:
        reservation = ApertureReservation(
            0x1000, 9, 0x10000000, 1, (), object()
        )
        lifecycle = ApertureLifecycle(reservation, ())
        self.assertTrue(begin_aperture_build(
            lifecycle, reservation.token, 0x1000, 9, ()
        ))
        self.assertTrue(verify_aperture_slots(lifecycle, (), {}))
        evidence = (40, 42, 2, (), (0x2000, 0x3000),
                    (0x2000, 0x3000), (0x2000, 0x3000))
        self.assertTrue(finalize_aperture_build(lifecycle, *evidence))
        proof = issue_aperture_activation_readiness(
            lifecycle, 40, 40, 40, 2, 42, 42
        )
        self.assertIsNotNone(proof)
        assert proof is not None
        self.assertTrue(consume_aperture_activation_readiness(proof, 40, 42, 42))
        self.assertTrue(lifecycle.phase_b_proof_consumed)

        # A fresh verified Phase-B pass begins a new proof lifecycle.
        lifecycle.state = "verified"
        self.assertTrue(finalize_aperture_build(lifecycle, *evidence))
        self.assertFalse(lifecycle.phase_b_proof_issued)
        self.assertFalse(lifecycle.phase_b_proof_consumed)
        self.assertIsNone(lifecycle.phase_b_issued_proof)
        replacement = issue_aperture_activation_readiness(
            lifecycle, 40, 40, 40, 2, 42, 42
        )
        self.assertIsNotNone(replacement)


    def test_phase_b_revalidation_revokes_previously_issued_readiness(self) -> None:
        reservation = ApertureReservation(
            0x1000, 9, 0x10000000, 1, (), object()
        )
        lifecycle = ApertureLifecycle(reservation, ())
        self.assertTrue(begin_aperture_build(
            lifecycle, reservation.token, 0x1000, 9, ()
        ))
        self.assertTrue(verify_aperture_slots(lifecycle, (), {}))
        self.assertTrue(finalize_aperture_build(
            lifecycle, 40, 42, 2, (), (0x2000, 0x3000),
            (0x2000, 0x3000), (0x2000, 0x3000),
        ))
        proof = issue_aperture_activation_readiness(
            lifecycle, 40, 40, 40, 2, 42, 42
        )
        self.assertIsNotNone(proof)
        assert proof is not None
        # Rechecking the mapping slots invalidates the prior Phase-B evidence
        # before any new result can be treated as ready.
        self.assertFalse(verify_aperture_slots(lifecycle, (), {0x1000: (0x2000, ())}))
        self.assertFalse(lifecycle.phase_b_validated)
        self.assertIsNone(lifecycle.phase_b_issued_proof)
        self.assertFalse(consume_aperture_activation_readiness(proof, 40, 42, 42))
        self.assertIsNone(issue_aperture_activation_readiness(
            lifecycle, 40, 40, 40, 2, 42, 42
        ))

    def test_phase_b_requires_exact_generation_journal_and_reachability(self) -> None:
        baseline = 40
        baseline_tables = (0x1000, 0x2000)
        retained = (0x3000, 0x4000)
        self.assertTrue(validate_aperture_allocator_evidence(
            baseline, 44, 4, baseline_tables,
            baseline_tables + retained, retained, retained,
        ))
        # A successful allocate followed by rollback contributes two mutations,
        # but leaves no retained journal entry.
        self.assertTrue(validate_aperture_allocator_evidence(
            baseline, 46, 6, baseline_tables,
            baseline_tables + retained, retained, retained,
        ))
        self.assertFalse(validate_aperture_allocator_evidence(
            baseline, 45, 4, baseline_tables,
            baseline_tables + retained, retained, retained,
        ))  # unexplained allocator mutation
        self.assertFalse(validate_aperture_allocator_evidence(
            baseline, 44, 4, baseline_tables,
            baseline_tables + retained + (0x5000,), retained, retained,
        ))  # unjournaled page-table owner claim
        self.assertFalse(validate_aperture_allocator_evidence(
            baseline, 44, 4, baseline_tables,
            baseline_tables + retained, retained, (0x3000,),
        ))  # journaled page is not reachable
        self.assertFalse(validate_aperture_allocator_evidence(
            baseline, 44, 4, baseline_tables,
            baseline_tables + retained, retained + (0x3000,), retained,
        ))  # duplicate journal entry
        self.assertFalse(validate_aperture_allocator_evidence(
            U64_LIMIT - 2, U64_LIMIT - 1, 2, baseline_tables,
            baseline_tables + retained, retained, retained,
        ))  # generation addition would wrap
        self.assertFalse(validate_aperture_allocator_evidence(
            True, 44, 4, baseline_tables,
            baseline_tables + retained, retained, retained,
        ))  # bool is not an allocator generation
        self.assertFalse(validate_aperture_allocator_evidence(
            baseline, 44, False, baseline_tables,
            baseline_tables + retained, retained, retained,
        ))  # bool is not a mutation count
        self.assertFalse(validate_aperture_allocator_evidence(
            baseline, 44, 4, list(baseline_tables),
            baseline_tables + retained, retained, retained,
        ))  # inventory containers must match the immutable tuple ABI
        self.assertFalse(validate_aperture_allocator_evidence(
            baseline, 44, 4, baseline_tables,
            baseline_tables + retained, (0x3000, True), retained,
        ))  # bool cannot masquerade as an aligned physical page
        self.assertFalse(validate_aperture_allocator_evidence(
            baseline, 44, 4, baseline_tables,
            baseline_tables + retained, None, retained,
        ))  # missing journal evidence fails closed
        self.assertFalse(validate_aperture_allocator_evidence(
            baseline, 44, 4, baseline_tables + (0x1000,),
            baseline_tables + retained, retained, retained,
        ))  # duplicate baseline owner inventory entry
        self.assertFalse(validate_aperture_allocator_evidence(
            baseline, 44, 4, baseline_tables,
            baseline_tables + retained + (0x3000,), retained, retained,
        ))  # duplicate current owner inventory entry
        self.assertFalse(validate_aperture_allocator_evidence(
            baseline, 44, 4, baseline_tables,
            baseline_tables + retained, retained + (0x5000,), retained,
        ))  # journal page without a matching new owner claim
        self.assertFalse(validate_aperture_allocator_evidence(
            baseline, 44, 4, baseline_tables,
            (0x2000,) + retained, retained, retained,
        ))  # baseline owner page disappeared
        self.assertFalse(validate_aperture_allocator_evidence(
            baseline, 44, 4, baseline_tables,
            baseline_tables + retained, retained, retained + (0x5000,),
        ))  # reachability cannot contain an unowned extra page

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


    def test_build_seal_is_distinct_from_paging_space_activation_seal(self) -> None:
        seal = ADDRESS_SPACE_BUILD_SOURCE.split(
            "address_space_build_seal:", 1
        )[1].split(".seal_verify_error:", 1)[0]
        self.assertIn("mov [r10 + ADDRESS_SPACE_BUILD_INFO.sealed_generation], r14", seal)
        self.assertIn("or dword [r10 + ADDRESS_SPACE_BUILD_INFO.flags], ADDRESS_SPACE_BUILD_FLAG_SEALED", seal)
        self.assertNotIn("call paging_space_seal_for_activation", seal)

        activation = ADDRESS_SPACE_BUILD_SOURCE.split(
            "address_space_build_prepare_activation:", 1
        )[1]
        self.assertIn(
            "cmp eax, (PAGING_SPACE_FLAG_VALID | PAGING_SPACE_FLAG_TLB_FLUSH_REQUIRED)",
            activation,
        )
        self.assertIn("call paging_space_seal_for_activation", activation)
        self.assertIn(
            "cmp rdx, [rbp + ADDRESS_SPACE_BUILD_INFO.sealed_generation]",
            activation,
        )

    def test_table_callback_cookie_tracks_every_successful_mutation_and_retained_pages(self) -> None:
        self.assertIn("PAGE_ALLOCATOR_TABLE_ALLOC_COOKIE_size != 32", PAGE_ALLOCATOR_ABI)
        for field, offset in (
            ("allocator_info", 0),
            ("table_pages_pointer", 8),
            ("table_capacity", 16),
            ("table_count", 20),
            ("flags", 24),
            ("mutation_count", 28),
        ):
            self.assertIn(
                f"PAGE_ALLOCATOR_TABLE_ALLOC_COOKIE.{field} != {offset}",
                PAGE_ALLOCATOR_ABI,
            )
        for field in (
            ".allocator_info:", ".table_pages_pointer:", ".table_capacity:",
            ".table_count:", ".mutation_count:",
        ):
            self.assertIn(field, PAGE_ALLOCATOR_ABI)
        allocate = PAGE_ALLOCATOR_SOURCE.split(
            "page_allocator_mapping_table_allocate:", 1
        )[1].split("page_allocator_mapping_table_release:", 1)[0]
        release = PAGE_ALLOCATOR_SOURCE.split(
            "page_allocator_mapping_table_release:", 1
        )[1].split("page_allocator_mapping_refresh_access:", 1)[0]
        self.assertIn("call page_allocator_allocate", allocate)
        self.assertIn("PAGE_ALLOCATOR_TABLE_ALLOC_COOKIE.allocator_info", allocate)
        self.assertIn("test rax, rax", allocate)
        self.assertIn("test rax, 7", allocate)
        self.assertLess(
            allocate.index("test rax, 7"),
            allocate.index("call page_allocator_allocate"),
        )
        self.assertIn("shl rax, 3", allocate)
        self.assertIn("add rcx, rax", allocate)
        self.assertIn("jc .table_alloc_bad", allocate)
        self.assertLess(
            allocate.index("add rcx, rax"),
            allocate.index("cmp qword [r9 + rdx * 8], 0"),
        )
        self.assertIn("inc dword [rbx + PAGE_ALLOCATOR_TABLE_ALLOC_COOKIE.mutation_count]", allocate)
        self.assertIn("inc dword [rbx + PAGE_ALLOCATOR_TABLE_ALLOC_COOKIE.table_count]", allocate)
        allocate_call = allocate.index("call page_allocator_allocate")
        allocate_success = allocate.index("cmp eax, 1", allocate_call)
        allocate_mutation = allocate.index(
            "inc dword [rbx + PAGE_ALLOCATOR_TABLE_ALLOC_COOKIE.mutation_count]"
        )
        allocate_journal_write = allocate.index(
            "mov [rdx + rcx * 8], rax", allocate_mutation
        )
        allocate_count = allocate.index(
            "inc dword [rbx + PAGE_ALLOCATOR_TABLE_ALLOC_COOKIE.table_count]",
            allocate_journal_write,
        )
        self.assertLess(allocate_call, allocate_success)
        self.assertLess(allocate_success, allocate_mutation)
        self.assertLess(allocate_mutation, allocate_journal_write)
        self.assertLess(allocate_journal_write, allocate_count)
        self.assertIn(
            "jne .table_alloc_bad",
            allocate[allocate_success:allocate_mutation],
        )
        self.assertIn("cmp dword [rbx + PAGE_ALLOCATOR_TABLE_ALLOC_COOKIE.mutation_count], -1", release)
        self.assertIn("PAGE_ALLOCATOR_TABLE_ALLOC_COOKIE.allocator_info", release)
        self.assertIn("test rax, rax", release)
        self.assertIn("test rax, 7", release)
        self.assertLess(
            release.index("test rax, 7"),
            release.index("call page_allocator_release"),
        )
        self.assertIn("PAGE_ALLOCATOR_TABLE_ALLOC_COOKIE.table_capacity", release)
        self.assertIn("cmp eax, PAGE_ALLOCATOR_MAPPING_MAX_TABLES", release)
        self.assertIn("cmp ecx, eax", release)
        self.assertIn("test rdx, 7", release)
        self.assertIn("shl rcx, 3", release)
        self.assertIn("add rax, rcx", release)
        self.assertIn("jc .table_release_bad", release)
        self.assertLess(
            release.index("cmp ecx, eax"),
            release.index("cmp [rdx + rcx * 8], rbp"),
        )
        self.assertLess(
            release.index("test rdx, 7"),
            release.index("cmp [rdx + rcx * 8], rbp"),
        )
        self.assertLess(
            release.index("add rax, rcx"),
            release.index("cmp [rdx + rcx * 8], rbp"),
        )
        self.assertIn("call page_allocator_release", release)
        self.assertIn("inc dword [rbx + PAGE_ALLOCATOR_TABLE_ALLOC_COOKIE.mutation_count]", release)
        self.assertIn("dec ecx", release)
        self.assertIn("mov qword [rdx + rcx * 8], 0", release)
        release_result = release.index("call page_allocator_release")
        release_success = release.index("cmp eax, 1", release_result)
        mutation = release.index(
            "inc dword [rbx + PAGE_ALLOCATOR_TABLE_ALLOC_COOKIE.mutation_count]"
        )
        count_decrement = release.index(
            "mov [rbx + PAGE_ALLOCATOR_TABLE_ALLOC_COOKIE.table_count], ecx"
        )
        entry_clear = release.index("mov qword [rdx + rcx * 8], 0")
        self.assertLess(release_result, release_success)
        self.assertLess(release_success, mutation)
        self.assertLess(mutation, count_decrement)
        self.assertLess(count_decrement, entry_clear)
        self.assertIn("jne .table_release_bad", release[release_success:mutation])

        refresh = PAGE_ALLOCATOR_SOURCE.split(
            "page_allocator_mapping_refresh_access:", 1
        )[1].split("page_allocator_mapping_smoke:", 1)[0]
        self.assertIn("test r13, 7", refresh)
        self.assertIn(
            "cmp rax, r14",
            refresh,
        )
        self.assertLess(
            refresh.index("test r13, 7"),
            refresh.index("cmp dword [r13 + PAGE_ALLOCATOR_TABLE_ALLOC_COOKIE.flags]"),
        )
        self.assertIn("PAGE_ALLOCATOR_TABLE_ALLOC_COOKIE.table_capacity", refresh)
        self.assertIn("cmp eax, PAGE_ALLOCATOR_MAPPING_MAX_TABLES", refresh)
        self.assertIn("PAGE_ALLOCATOR_TABLE_ALLOC_COOKIE.table_pages_pointer", refresh)
        self.assertIn("shl rax, 3", refresh)
        self.assertIn("add rcx, rax", refresh)
        self.assertIn("jc .refresh_bad", refresh)
        refresh_loop = refresh.index(".refresh_table_loop:")
        self.assertLess(refresh.index("cmp rax, r14"), refresh_loop)
        self.assertLess(refresh.index("cmp ecx, eax"), refresh_loop)
        self.assertLess(refresh.index("add rcx, rax"), refresh_loop)
        self.assertLess(refresh.index("test rdx, 7"), refresh_loop)
        self.assertIn("call page_access_register_verified", refresh)
        self.assertIn("cmp [r15 + PAGE_ACCESS_INFO.mapping_count], ecx", refresh)
        self.assertLess(
            refresh.index("call page_access_register_verified"),
            refresh.index("cmp [r15 + PAGE_ACCESS_INFO.mapping_count], ecx"),
        )
        self.assertLess(
            refresh.index(".refresh_verify:"),
            refresh.index("cmp [r15 + PAGE_ACCESS_INFO.mapping_count], ecx"),
        )
        refresh_verify = refresh.split(".refresh_verify:", 1)[1]
        table_count = refresh_verify.index("mov eax, [rsp + 16]")
        include_root = refresh_verify.index("lea ecx, [rax + 1]")
        include_data = refresh_verify.index("add ecx, [rsp + 32]")
        exact_count = refresh_verify.index(
            "cmp [r15 + PAGE_ACCESS_INFO.mapping_count], ecx"
        )
        generation_check = refresh_verify.index(
            "PAGE_ALLOCATOR_INFO.generation"
        )
        self.assertLess(table_count, include_root)
        self.assertLess(include_root, include_data)
        self.assertLess(include_data, exact_count)
        self.assertLess(exact_count, generation_check)
        self.assertIn("jne .refresh_bad", refresh_verify[exact_count:generation_check])

    def test_boot_map_context_abi_offsets_are_pinned(self) -> None:
        self.assertIn("BOOT_MAP_CONTEXT_size != 120", BOOT_MAP_ABI)
        for field, offset in (
            ("boot_info", 0),
            ("memory_map_info", 8),
            ("cache_policy_info", 16),
            ("target_paging_info", 24),
            ("direct_map_install_info", 32),
            ("edit_context", 40),
            ("commit_context", 48),
            ("table_alloc_context", 56),
            ("page_allocator_info", 64),
            ("plan_info", 72),
            ("install_info", 80),
            ("install_lock", 88),
            ("ranges_pointer", 96),
            ("ranges_capacity", 104),
            ("flags", 108),
            ("reserved", 112),
        ):
            self.assertIn(f"BOOT_MAP_CONTEXT.{field} != {offset}", BOOT_MAP_ABI)

    def test_boot_map_install_info_abi_offsets_are_pinned(self) -> None:
        self.assertIn("BOOT_MAP_INSTALL_INFO_size != 72", BOOT_MAP_ABI)
        for field, offset in (
            ("flags", 0),
            ("last_error", 4),
            ("root_physical", 8),
            ("expected_pages", 16),
            ("committed_pages", 24),
            ("committed_bytes", 32),
            ("estimated_table_pages", 40),
            ("failed_physical", 48),
            ("current_range", 56),
            ("plan_error", 60),
            ("allocator_generation", 64),
        ):
            self.assertIn(f"BOOT_MAP_INSTALL_INFO.{field} != {offset}", BOOT_MAP_ABI)

    def test_boot_map_plan_info_abi_offsets_are_pinned(self) -> None:
        self.assertIn("BOOT_MAP_PLAN_INFO_size != 88", BOOT_MAP_ABI)
        for field, offset in (
            ("flags", 0),
            ("last_error", 4),
            ("range_count", 8),
            ("range_capacity", 12),
            ("level_count", 16),
            ("reserved", 20),
            ("ranges_pointer", 24),
            ("total_pages", 32),
            ("total_bytes", 40),
            ("table_pages", 48),
            ("kernel_pages", 56),
            ("loader_pages", 64),
            ("acpi_pages", 72),
            ("framebuffer_pages", 80),
        ):
            self.assertIn(f"BOOT_MAP_PLAN_INFO.{field} != {offset}", BOOT_MAP_ABI)

    def test_direct_map_info_abi_offsets_are_pinned(self) -> None:
        self.assertIn("DIRECT_MAP_INFO_size != 72", DIRECT_MAP_ABI)
        for field, offset in (
            ("flags", 0),
            ("last_error", 4),
            ("range_count", 8),
            ("range_capacity", 12),
            ("ranges_pointer", 16),
            ("virtual_base", 24),
            ("total_pages", 32),
            ("total_bytes", 40),
            ("highest_physical_end", 48),
            ("physical_address_bits", 56),
            ("virtual_address_bits", 60),
            ("level_count", 64),
            ("reserved", 68),
        ):
            self.assertIn(f"DIRECT_MAP_INFO.{field} != {offset}", DIRECT_MAP_ABI)

    def test_page_allocator_info_abi_offsets_are_pinned(self) -> None:
        self.assertIn("PAGE_ALLOCATOR_INFO_size != 72", PAGE_ALLOCATOR_ABI)
        for field, offset in (
            ("flags", 0),
            ("last_error", 4),
            ("free_range_count", 8),
            ("free_range_capacity", 12),
            ("owner_count", 16),
            ("owner_capacity", 20),
            ("total_pages", 24),
            ("free_pages", 32),
            ("owned_pages", 40),
            ("free_ranges_pointer", 48),
            ("owners_pointer", 56),
            ("generation", 64),
        ):
            self.assertIn(f"PAGE_ALLOCATOR_INFO.{field} != {offset}", PAGE_ALLOCATOR_ABI)

    def test_page_free_range_abi_offsets_are_pinned(self) -> None:
        self.assertIn("PAGE_FREE_RANGE_size != 16", PAGE_ALLOCATOR_ABI)
        for field, offset in (
            ("base", 0),
            ("page_count", 8),
        ):
            self.assertIn(f"PAGE_FREE_RANGE.{field} != {offset}", PAGE_ALLOCATOR_ABI)

    def test_page_owner_range_abi_offsets_are_pinned(self) -> None:
        self.assertIn("PAGE_OWNER_RANGE_size != 24", PAGE_ALLOCATOR_ABI)
        for field, offset in (
            ("base", 0),
            ("page_count", 8),
            ("owner_id", 16),
            ("flags", 20),
        ):
            self.assertIn(f"PAGE_OWNER_RANGE.{field} != {offset}", PAGE_ALLOCATOR_ABI)

    def test_paging_space_info_abi_offsets_are_pinned(self) -> None:
        self.assertIn("PAGING_SPACE_INFO_size != 64", PAGING_ABI)
        for field, offset in (
            ("flags", 0),
            ("last_error", 4),
            ("root_physical", 8),
            ("generation", 16),
            ("mapping_count", 24),
            ("mapping_capacity", 28),
            ("mappings_pointer", 32),
            ("pcid", 40),
            ("level_count", 44),
            ("activation_generation", 48),
            ("table_page_release_failures", 56),
            ("physical_address_bits", 60),
        ):
            self.assertIn(f"PAGING_SPACE_INFO.{field} != {offset}", PAGING_ABI)

    def test_paging_space_mapping_abi_offsets_are_pinned(self) -> None:
        self.assertIn("PAGING_SPACE_MAPPING_size != 40", PAGING_ABI)
        for field, offset in (
            ("virtual_base", 0),
            ("physical_base", 8),
            ("page_count", 16),
            ("owner_id", 24),
            ("map_flags", 28),
            ("flags", 32),
            ("reserved", 36),
        ):
            self.assertIn(f"PAGING_SPACE_MAPPING.{field} != {offset}", PAGING_ABI)

    def test_paging_space_context_abi_offsets_are_pinned(self) -> None:
        self.assertIn("PAGING_SPACE_CONTEXT_size != 80", PAGING_ABI)
        for field, offset in (
            ("target_paging_info", 0),
            ("active_paging_info", 8),
            ("table_resolver", 16),
            ("resolver_cookie", 24),
            ("table_owner_validator", 32),
            ("table_owner_cookie", 40),
            ("target_validator", 48),
            ("target_cookie", 56),
            ("serialization_lock", 64),
            ("flags", 72),
            ("reserved", 76),
        ):
            self.assertIn(f"PAGING_SPACE_CONTEXT.{field} != {offset}", PAGING_ABI)

    def test_paging_edit_context_abi_offsets_are_pinned(self) -> None:
        self.assertIn("PAGING_EDIT_CONTEXT_size != 56", PAGING_ABI)
        for field, offset in (
            ("paging_info", 0),
            ("table_resolver", 8),
            ("resolver_cookie", 16),
            ("target_validator", 24),
            ("target_cookie", 32),
            ("target_owner_id", 40),
            ("flags", 44),
            ("reserved", 48),
        ):
            self.assertIn(f"PAGING_EDIT_CONTEXT.{field} != {offset}", PAGING_ABI)

    def test_paging_edit_plan_abi_offsets_are_pinned(self) -> None:
        self.assertIn("PAGING_EDIT_PLAN_size != 112", PAGING_ABI)
        for field, offset in (
            ("virtual_address", 0),
            ("physical_address", 8),
            ("leaf_entry", 16),
            ("parent_table_physical", 24),
            ("indices", 32),
            ("level_count", 72),
            ("missing_level", 76),
            ("map_flags", 80),
            ("owner_id", 84),
            ("plan_flags", 88),
            ("reserved", 92),
            ("root_physical", 96),
            ("cr3_raw", 104),
        ):
            self.assertIn(f"PAGING_EDIT_PLAN.{field} != {offset}", PAGING_ABI)

    def test_paging_commit_context_abi_offsets_are_pinned(self) -> None:
        self.assertIn("PAGING_COMMIT_CONTEXT_size != 104", PAGING_ABI)
        for field, offset in (
            ("edit_context", 0),
            ("active_paging_info", 8),
            ("table_owner_validator", 16),
            ("table_owner_cookie", 24),
            ("writable_alias_resolver", 32),
            ("writable_cookie", 40),
            ("serialization_lock", 48),
            ("flags", 56),
            ("table_owner_id", 60),
            ("reserved", 64),
            ("mmio_registry", 72),
            ("mmio_handle", 80),
            ("cache_policy", 88),
            ("reserved2", 96),
        ):
            self.assertIn(f"PAGING_COMMIT_CONTEXT.{field} != {offset}", PAGING_ABI)

    def test_paging_table_alloc_context_abi_offsets_are_pinned(self) -> None:
        self.assertIn("PAGING_TABLE_ALLOC_CONTEXT_size != 40", PAGING_ABI)
        for field, offset in (
            ("allocate_page", 0),
            ("allocate_cookie", 8),
            ("release_page", 16),
            ("release_cookie", 24),
            ("flags", 32),
            ("reserved", 36),
        ):
            self.assertIn(f"PAGING_TABLE_ALLOC_CONTEXT.{field} != {offset}", PAGING_ABI)

    def test_paging_root_set_init_context_abi_offsets_are_pinned(self) -> None:
        self.assertIn("PAGING_ROOT_SET_INIT_CONTEXT_size != 64", PAGING_ROOT_SET_ABI)
        for field, offset in (
            ("root_set", 0),
            ("roots_pointer", 8),
            ("paging_info", 16),
            ("table_resolver", 24),
            ("resolver_cookie", 32),
            ("table_owner_validator", 40),
            ("owner_cookie", 48),
            ("flags", 56),
            ("reserved", 60),
        ):
            self.assertIn(f"PAGING_ROOT_SET_INIT_CONTEXT.{field} != {offset}", PAGING_ROOT_SET_ABI)

    def test_paging_root_set_finalize_context_abi_offsets_are_pinned(self) -> None:
        self.assertIn("PAGING_ROOT_SET_FINALIZE_CONTEXT_size != 56", PAGING_ROOT_SET_ABI)
        for field, offset in (
            ("root_set", 0),
            ("root_physical", 8),
            ("space_info", 16),
            ("space_context", 24),
            ("release_root_page", 32),
            ("release_cookie", 40),
            ("flags", 48),
            ("reserved", 52),
        ):
            self.assertIn(f"PAGING_ROOT_SET_FINALIZE_CONTEXT.{field} != {offset}", PAGING_ROOT_SET_ABI)

    def test_boot_map_range_abi_offsets_are_pinned(self) -> None:
        self.assertIn("BOOT_MAP_RANGE_size != 24", BOOT_MAP_ABI)
        for field, offset in (
            ("base", 0),
            ("length", 8),
            ("map_flags", 16),
            ("owner_id", 20),
        ):
            self.assertIn(f"BOOT_MAP_RANGE.{field} != {offset}", BOOT_MAP_ABI)

    def test_direct_map_range_abi_offsets_are_pinned(self) -> None:
        self.assertIn("DIRECT_MAP_RANGE_size != 32", DIRECT_MAP_ABI)
        for field, offset in (
            ("physical_base", 0),
            ("virtual_base", 8),
            ("page_count", 16),
            ("flags", 24),
            ("reserved", 28),
        ):
            self.assertIn(f"DIRECT_MAP_RANGE.{field} != {offset}", DIRECT_MAP_ABI)

    def test_page_allocator_root_smoke_context_abi_offsets_are_pinned(self) -> None:
        self.assertIn("PAGE_ALLOCATOR_ROOT_SMOKE_CONTEXT_size != 104", PAGE_ALLOCATOR_ABI)
        for field, offset in (
            ("allocator_info", 0),
            ("page_access_info", 8),
            ("active_paging_info", 16),
            ("resolver_cookie", 24),
            ("cache_policy_info", 32),
            ("root_set", 40),
            ("target_paging_info", 48),
            ("root_descriptor", 56),
            ("space_info", 64),
            ("space_context", 72),
            ("mapping_storage", 80),
            ("mapping_capacity", 88),
            ("flags", 92),
            ("reserved", 96),
        ):
            self.assertIn(f"PAGE_ALLOCATOR_ROOT_SMOKE_CONTEXT.{field} != {offset}", PAGE_ALLOCATOR_ABI)

    def test_page_allocator_alias_context_abi_offsets_are_pinned(self) -> None:
        self.assertIn("PAGE_ALLOCATOR_ALIAS_CONTEXT_size != 32", PAGE_ALLOCATOR_ABI)
        for field, offset in (
            ("active_paging_info", 0),
            ("resolver_cookie", 8),
            ("cache_policy_info", 16),
            ("flags", 24),
            ("reserved", 28),
        ):
            self.assertIn(f"PAGE_ALLOCATOR_ALIAS_CONTEXT.{field} != {offset}", PAGE_ALLOCATOR_ABI)

    def test_page_allocator_mapping_smoke_context_abi_offsets_are_pinned(self) -> None:
        self.assertIn("PAGE_ALLOCATOR_MAPPING_SMOKE_CONTEXT_size != 32", PAGE_ALLOCATOR_ABI)
        for field, offset in (
            ("root_context", 0),
            ("mmio_registry", 8),
            ("virtual_address", 16),
            ("flags", 24),
            ("reserved", 28),
        ):
            self.assertIn(f"PAGE_ALLOCATOR_MAPPING_SMOKE_CONTEXT.{field} != {offset}", PAGE_ALLOCATOR_ABI)

    def test_all_m182_public_include_struct_fields_have_offset_assertions(self) -> None:
        for source_name, source in (
            ("ADDRESS_SPACE_BUILD_ABI", ADDRESS_SPACE_BUILD_ABI),
            ("BOOT_MAP_ABI", BOOT_MAP_ABI),
            ("DIRECT_MAP_ABI", DIRECT_MAP_ABI),
            ("PAGE_ALLOCATOR_ABI", PAGE_ALLOCATOR_ABI),
            ("APERTURE_ABI", APERTURE_ABI),
        ):
            for match in re.finditer(r"(?ms)^struc (\w+)\n(.*?)^endstruc$", source):
                name, body = match.groups()
                fields = re.findall(r"(?m)^\s+\.([A-Za-z0-9_]+):", body)
                self.assertTrue(fields, f"{source_name}:{name} has no fields")
                self.assertIn(f"{name}_size !=", source, f"{source_name}:{name} size")
                for field in fields:
                    self.assertIn(
                        f"%if {name}.{field} !=",
                        source,
                        f"{source_name}:{name}.{field}",
                    )

class PagingCoreAbiSourceContractTests(unittest.TestCase):
    def test_every_paging_include_struct_field_has_an_offset_assertion(self) -> None:
        for match in re.finditer(r"(?ms)^struc (\w+)\n(.*?)^endstruc$", PAGING_ABI):
            name, body = match.groups()
            fields = re.findall(r"(?m)^\s+\.([A-Za-z0-9_]+):", body)
            self.assertTrue(fields, name)
            self.assertIn(f"{name}_size !=", PAGING_ABI)
            for field in fields:
                self.assertIn(f"%if {name}.{field} !=", PAGING_ABI, f"{name}.{field}")

    def test_every_root_set_include_struct_field_has_an_offset_assertion(self) -> None:
        for match in re.finditer(r"(?ms)^struc (\w+)\n(.*?)^endstruc$", PAGING_ROOT_SET_ABI):
            name, body = match.groups()
            fields = re.findall(r"(?m)^\s+\.([A-Za-z0-9_]+):", body)
            self.assertTrue(fields, name)
            self.assertIn(f"{name}_size !=", PAGING_ROOT_SET_ABI)
            for field in fields:
                self.assertIn(f"%if {name}.{field} !=", PAGING_ROOT_SET_ABI, f"{name}.{field}")

    def test_paging_info_abi_offsets_are_pinned(self) -> None:
        self.assertIn("PAGING_INFO_size != 64", PAGING_ABI)
        for field, offset in (
            ("flags", 0),
            ("last_error", 4),
            ("cr0", 8),
            ("cr3_raw", 16),
            ("root_physical", 24),
            ("cr4", 32),
            ("efer", 40),
            ("physical_address_bits", 48),
            ("virtual_address_bits", 52),
            ("level_count", 56),
            ("reserved", 60),
        ):
            self.assertIn(f"PAGING_INFO.{field} != {offset}", PAGING_ABI)

    def test_paging_result_abi_offsets_are_pinned(self) -> None:
        self.assertIn("PAGING_RESULT_size != 32", PAGING_ABI)
        for field, offset in (
            ("physical_address", 0),
            ("page_size", 8),
            ("leaf_entry", 16),
            ("effective_flags", 24),
        ):
            self.assertIn(f"PAGING_RESULT.{field} != {offset}", PAGING_ABI)

    def test_paging_uefi_resolver_context_abi_offsets_are_pinned(self) -> None:
        self.assertIn("PAGING_UEFI_RESOLVER_CONTEXT_size != 16", PAGING_ABI)
        for field, offset in (
            ("boot_info", 0),
            ("paging_info", 8),
        ):
            self.assertIn(f"PAGING_UEFI_RESOLVER_CONTEXT.{field} != {offset}", PAGING_ABI)

    def test_paging_space_map_request_abi_offsets_are_pinned(self) -> None:
        self.assertIn("PAGING_SPACE_MAP_REQUEST_size != 32", PAGING_ABI)
        for field, offset in (
            ("virtual_base", 0),
            ("physical_base", 8),
            ("page_count", 16),
            ("owner_id", 24),
            ("map_flags", 28),
        ):
            self.assertIn(f"PAGING_SPACE_MAP_REQUEST.{field} != {offset}", PAGING_ABI)

    def test_paging_space_unmap_context_abi_offsets_are_pinned(self) -> None:
        self.assertIn("PAGING_SPACE_UNMAP_CONTEXT_size != 56", PAGING_ABI)
        for field, offset in (
            ("space_context", 0),
            ("writable_alias_resolver", 8),
            ("writable_cookie", 16),
            ("release_table_page", 24),
            ("release_cookie", 32),
            ("reclaimed_count", 40),
            ("leaked_count", 44),
            ("flags", 48),
            ("reserved", 52),
        ):
            self.assertIn(f"PAGING_SPACE_UNMAP_CONTEXT.{field} != {offset}", PAGING_ABI)

class ApertureRegistrySourceContractTests(unittest.TestCase):
    def test_registry_is_distinct_root_scoped_and_bounded(self) -> None:
        self.assertIn("%define PAGING_APERTURE_MAX_RESERVATIONS 16", APERTURE_ABI)
        self.assertIn("struc PAGING_APERTURE_ROW", APERTURE_ABI)
        self.assertIn("PAGING_APERTURE_ROW_size != 96", APERTURE_ABI)
        self.assertIn("PAGING_APERTURE_ROW.root_generation", PAGING_SPACE_SOURCE)
        self.assertIn("PAGING_APERTURE_ROW.manifest_fingerprint", PAGING_SPACE_SOURCE)
        self.assertIn("paging_aperture_registry_validate_internal", PAGING_SPACE_SOURCE)
        self.assertIn("PAGING_APERTURE_ERROR_REGISTRY", PAGING_SPACE_SOURCE)

    def test_paging_aperture_row_abi_offsets_are_pinned(self) -> None:
        self.assertIn("PAGING_APERTURE_ROW_size != 96", APERTURE_ABI)
        for field, offset in (
            ("root_physical", 0),
            ("root_set_pointer", 8),
            ("root_generation", 16),
            ("root_set_generation", 24),
            ("manifest_generation", 32),
            ("manifest_fingerprint", 40),
            ("manifest_hash", 48),
            ("virtual_base", 56),
            ("virtual_end", 64),
            ("capability", 72),
            ("manifest_count", 80),
            ("virtual_address_bits", 84),
            ("flags", 88),
            ("reserved", 92),
        ):
            self.assertIn(f"PAGING_APERTURE_ROW.{field} != {offset}", APERTURE_ABI)

    def test_paging_aperture_resolver_context_abi_offsets_are_pinned(self) -> None:
        self.assertIn("PAGING_APERTURE_RESOLVER_CONTEXT_size != 64", APERTURE_ABI)
        for field, offset in (
            ("root_set_info", 0),
            ("space_info", 8),
            ("root_physical", 16),
            ("root_generation", 24),
            ("root_set_generation", 32),
            ("manifest_generation", 40),
            ("capability", 48),
            ("flags", 56),
            ("reserved", 60),
        ):
            self.assertIn(f"PAGING_APERTURE_RESOLVER_CONTEXT.{field} != {offset}", APERTURE_ABI)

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

    def test_full_aperture_authority_is_revalidated_after_callbacks_before_publication(self) -> None:
        allocation = PAGING_COMMIT_FULL_SOURCE.index(".full_allocate_loop:")
        allocation_done = PAGING_COMMIT_FULL_SOURCE.index(".full_allocations_done:")
        final_policy = PAGING_COMMIT_FULL_SOURCE.index(
            "call paging_mapping_policy_validate", allocation_done
        )
        final_authority = PAGING_COMMIT_FULL_SOURCE.index(
            "call paging_aperture_authorize_commit", final_policy
        )
        commit_fence = PAGING_COMMIT_FULL_SOURCE.index("mfence", final_authority)
        publish_links = PAGING_COMMIT_FULL_SOURCE.index(
            ".full_publish_links:", commit_fence
        )
        first_link_store = PAGING_COMMIT_FULL_SOURCE.index(
            "mov [r8 + rdx * 8], rax", publish_links
        )
        self.assertLess(allocation, allocation_done)
        self.assertLess(allocation_done, final_policy)
        self.assertLess(final_policy, final_authority)
        self.assertLess(final_authority, commit_fence)
        self.assertLess(commit_fence, publish_links)
        self.assertLess(publish_links, first_link_store)
        # The commit gate is after all allocator/alias callbacks, not merely
        # after the pre-allocation exact-plan authorization.
        self.assertGreater(final_authority, allocation_done)

    def test_full_commit_requires_one_nonnull_cookie_for_aperture_callbacks(self) -> None:
        block = PAGING_COMMIT_FULL_SOURCE.split(
            ".full_aperture_context_valid:", 1
        )[1].split(".full_callback_cookie_pair_valid:", 1)[0]
        self.assertIn("PAGING_EDIT_CONTEXT.reserved", block)
        self.assertIn("PAGING_TABLE_ALLOC_CONTEXT.allocate_cookie", block)
        self.assertIn("test rax, rax", block)
        self.assertIn("PAGING_TABLE_ALLOC_CONTEXT.release_cookie", block)
        self.assertIn("jne .full_context_error", block)
        self.assertLess(
            PAGING_COMMIT_FULL_SOURCE.index(".full_callback_cookie_pair_valid:"),
            PAGING_COMMIT_FULL_SOURCE.index(".full_allocate_loop:"),
        )
        self.assertLess(
            PAGING_COMMIT_FULL_SOURCE.index("cmp rax, [r14 + PAGING_TABLE_ALLOC_CONTEXT.release_cookie]"),
            PAGING_COMMIT_FULL_SOURCE.index(".full_allocate_loop:"),
        )
        self.assertLess(
            PAGING_COMMIT_FULL_SOURCE.index(".full_aperture_context_valid:"),
            PAGING_COMMIT_FULL_SOURCE.index("call paging_aperture_authorize_plan"),
        )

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
        self.assertIn("after the paging-space activation seal", bind)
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
        # Until Phase-B proof consumption is wired into the kernel, activation
        # must retain the conservative equality gate rather than treating the
        # host-side handoff model as authorization.
        boot_generation_check = prepare.index(
            "cmp rdx, [rbp + ADDRESS_SPACE_BUILD_INFO.sealed_generation]"
        )
        report_generation_publish = prepare.index(
            "mov [r12 + ADDRESS_SPACE_ACTIVATION_REPORT.allocator_generation], rdx"
        )
        seal_call = prepare.index("call paging_space_seal_for_activation")
        post_seal_allocator_check = prepare.index(
            "cmp rax, [rsp + 144]", seal_call
        )
        ready_publish = prepare.index(
            "ADDRESS_SPACE_ACTIVATION_REPORT_LEDGER_SEALED | ADDRESS_SPACE_ACTIVATION_REPORT_READY"
        )
        self.assertLess(boot_generation_check, report_generation_publish)
        self.assertLess(report_generation_publish, seal_call)
        self.assertLess(seal_call, post_seal_allocator_check)
        self.assertLess(post_seal_allocator_check, ready_publish)
        self.assertIn("mov [rsp + 144], rax", prepare)
        self.assertIn("allocate_page", full_commit)
        self.assertIn(
            "call [r14 + PAGING_TABLE_ALLOC_CONTEXT.allocate_page]",
            full_commit,
        )


    def test_allocator_owner_claim_rejects_overlap_before_mutation(self) -> None:
        claim = PAGE_ALLOCATOR_SOURCE.split(
            "page_allocator_claim:", 1
        )[1].split("\npage_allocator_allocate:", 1)[0]
        self.assertIn(".claim_scan_owners:", claim)
        self.assertIn("cmp r12, rax", claim)
        self.assertIn("cmp [rsp + CLAIM_LOCAL_END], r8", claim)
        self.assertIn("jmp .claim_fail_ledger", claim)
        self.assertLess(
            claim.index(".claim_scan_owners:"),
            claim.index(".claim_prepare_split:"),
        )
        self.assertLess(
            claim.index(".claim_prepare_split:"),
            claim.index("; Update one free extent"),
        )

    def test_allocator_owner_predicate_validates_complete_ledgers(self) -> None:
        owner = PAGE_ACCESS_SOURCE.split(
            "page_access_owner_contains:", 1
        )[1].split("\n; Read-only inverse ownership predicate", 1)[0]
        # The ownership query is accepted only after validating the complete
        # free and owner inventories, not merely the requested page interval.
        for evidence in (
            "PAGE_ALLOCATOR_INFO.free_range_count",
            "PAGE_ALLOCATOR_INFO.free_range_capacity",
            "PAGE_ALLOCATOR_INFO.free_pages",
            "PAGE_ALLOCATOR_INFO.owner_count",
            "PAGE_ALLOCATOR_INFO.owner_capacity",
            "PAGE_ALLOCATOR_INFO.owned_pages",
            "PAGE_OWNER_RANGE.owner_id",
            "PAGE_OWNER_RANGE.flags",
        ):
            self.assertIn(evidence, owner)
        self.assertIn("cmp ebp, 1", owner)
        self.assertIn("PAGE_ACCESS_ERROR_OWNER_MISMATCH", owner)
        self.assertLess(
            owner.index("add rax, [rbx + PAGE_ALLOCATOR_INFO.owned_pages]"),
            owner.index("cmp rax, [rbx + PAGE_ALLOCATOR_INFO.total_pages]"),
        )
        self.assertLess(
            owner.index("cmp rax, [rbx + PAGE_ALLOCATOR_INFO.owned_pages]"),
            owner.index("test ebp, ebp"),
        )
        self.assertIn("PAGE_ACCESS_ERROR_NOT_OWNED", owner)
        self.assertIn("PAGE_ACCESS_ERROR_LEDGER", owner)
        self.assertLess(
            owner.index(".owner_free_scan:"),
            owner.index(".owner_scan:"),
        )
        self.assertLess(
            owner.index("cmp rax, [rbx + PAGE_ALLOCATOR_INFO.free_pages]"),
            owner.index(".owner_scan:"),
        )
        self.assertLess(
            owner.index("cmp rax, [rbx + PAGE_ALLOCATOR_INFO.owned_pages]"),
            owner.index(".owner_scan_done:") + 200,
        )

    def test_refresh_access_registers_only_allocator_owned_pages(self) -> None:
        register = PAGE_ACCESS_SOURCE.split(
            "page_access_register_verified:", 1
        )[1].split("\npage_access_", 1)[0]
        self.assertIn("call page_access_owner_contains", register)
        self.assertLess(
            register.index("call page_access_owner_contains"),
            register.index(".reg_insert:"),
        )

        refresh = PAGE_ALLOCATOR_SOURCE.split(
            "page_allocator_mapping_refresh_access:", 1
        )[1].split("; M173 startup smoke", 1)[0]
        # Root, data, and retained table pages all pass through the verified
        # owner-backed registration path before the exact mapping-count check.
        self.assertGreaterEqual(
            refresh.count("call page_access_register_verified"), 3
        )
        self.assertIn(
            "cmp [r15 + PAGE_ACCESS_INFO.mapping_count], ecx", refresh
        )
        self.assertIn(
            "cmp [r15 + PAGE_ACCESS_INFO.allocator_generation], rax", refresh
        )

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
        self.assertNotIn(".reserved:", cookie)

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


    def test_allocator_mutation_counter_tracks_only_successful_callbacks(self) -> None:
        allocate = PAGE_ALLOCATOR_SOURCE.split(
            "page_allocator_mapping_table_allocate:", 1
        )[1].split("page_allocator_mapping_table_release:", 1)[0]
        release = PAGE_ALLOCATOR_SOURCE.split(
            "page_allocator_mapping_table_release:", 1
        )[1].split("page_allocator_mapping_refresh_access:", 1)[0]
        counter = "PAGE_ALLOCATOR_TABLE_ALLOC_COOKIE.mutation_count"
        for block, callback in ((allocate, "page_allocator_allocate"),
                                (release, "page_allocator_release")):
            saturation = block.index(f"cmp dword [rbx + {counter}], -1")
            invoke = block.index(f"call {callback}")
            success = block.index("cmp eax, 1", invoke)
            increment = block.index(f"inc dword [rbx + {counter}]")
            failure = block.index("jne .table_" + ("alloc" if callback.endswith("allocate") else "release") + "_bad", success)
            self.assertLess(saturation, invoke)
            self.assertLess(invoke, success)
            self.assertLess(success, increment)
            self.assertLess(failure, increment)
            self.assertEqual(block.count(f"inc dword [rbx + {counter}]"), 1)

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




    def test_build_seal_and_paging_space_seal_remain_distinct_gates(self) -> None:
        seal = ADDRESS_SPACE_BUILD_SOURCE.split("address_space_build_seal:", 1)[1].split(
            "address_space_build_prepare_activation:", 1
        )[0]
        prepare = ADDRESS_SPACE_BUILD_SOURCE.split(
            "address_space_build_prepare_activation:", 1
        )[1]
        reserve = PAGING_SPACE_SOURCE.split("paging_aperture_reserve:", 1)[1].split(
            "paging_aperture_release:", 1
        )[0]
        final_authorizer = PAGING_SPACE_SOURCE.split(
            "paging_aperture_authorize_commit:", 1
        )[1].split("paging_aperture_verify:", 1)[0]

        # Build sealing publishes only the build-info seal and its original
        # allocator generation; paging-space sealing remains a later step.
        self.assertIn("ADDRESS_SPACE_BUILD_INFO.sealed_generation", seal)
        self.assertIn("ADDRESS_SPACE_BUILD_FLAG_SEALED", seal)
        self.assertNotIn("call paging_space_seal_for_activation", seal)
        self.assertIn("call paging_space_seal_for_activation", prepare)
        self.assertIn("ADDRESS_SPACE_BUILD_INFO.sealed_generation", prepare)
        self.assertIn("PAGING_SPACE_FLAG_SEALED", reserve)
        self.assertIn("PAGING_SPACE_FLAG_SEALED", final_authorizer)
        self.assertNotIn("PAGING_APERTURE_SIDECAR_BUILDING", final_authorizer)

    def test_build_authorization_scaffold_is_not_accepted_as_general_or_final_authority(self) -> None:
        registry = PAGING_SPACE_SOURCE.split(
            "paging_aperture_registry_validate_internal:", 1
        )[1].split("paging_aperture_registry_validate:", 1)[0]
        reserve = PAGING_SPACE_SOURCE.split("paging_aperture_reserve:", 1)[1].split(
            "paging_aperture_release:", 1
        )[0]
        self.assertIn(".apreg_sidecar_zero:", registry)
        self.assertIn("jne .apreg_invalid", registry)
        self.assertIn("callable from lockless readers", registry)
        self.assertIn("never dereference sidecar", registry)
        sidecar_scan = registry.split(
            ".apreg_sidecar_zero:", 1
        )[1].split(".apreg_row_state_valid:", 1)[0]
        self.assertIn("cmp qword [r15], 0", sidecar_scan)
        self.assertNotIn("[r15 +", sidecar_scan)
        self.assertNotIn("call ", sidecar_scan)
        self.assertIn(".apreserve_sidecar_zero:", reserve)
        self.assertIn("jne .apreserve_registry", reserve)

    def test_aperture_registry_deep_validation_stays_out_of_reader_paths(self) -> None:
        deep_validator = "paging_aperture_build_sidecar_validate_locked"
        range_check = PAGING_SPACE_SOURCE.split(
            "paging_aperture_check_range:", 1
        )[1].split("paging_aperture_release:", 1)[0]
        plan_authorizer = PAGING_SPACE_SOURCE.split(
            "paging_aperture_authorize_plan:", 1
        )[1].split("paging_aperture_authorize_commit:", 1)[0]
        resolver = PAGING_SPACE_SOURCE.split(
            "paging_aperture_table_resolver:", 1
        )[1].split("paging_aperture_validate_activation_locked:", 1)[0]
        for reader in (range_check, plan_authorizer, resolver):
            self.assertNotIn(deep_validator, reader)

        # The shared registry predicate is intentionally shallow. The
        # all-zero sidecar scan remains the fail-closed policy until the
        # deep validator and lock-held lifecycle call sites ship together.
        registry = PAGING_SPACE_SOURCE.split(
            "paging_aperture_registry_validate_internal:", 1
        )[1].split("paging_aperture_registry_validate:", 1)[0]
        self.assertIn("callable from lockless readers", registry)
        self.assertNotIn(deep_validator, registry)
        self.assertIn(".apreg_sidecar_zero:", registry)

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
        registry_zero = registry.split(
            ".apreg_sidecar_zero:", 1
        )[1].split(".apreg_row_state_valid:", 1)[0]
        self.assertIn("cmp qword [r15], 0", registry_zero)
        self.assertIn("add r15, 8", registry_zero)
        self.assertIn("dec r14d", registry_zero)
        self.assertIn("jnz .apreg_sidecar_zero", registry_zero)
        self.assertLess(
            registry_zero.index("cmp qword [r15], 0"),
            registry_zero.index("add r15, 8"),
        )
        self.assertLess(
            registry_zero.index("add r15, 8"),
            registry_zero.index("dec r14d"),
        )

        reserve_zero = reserve.split(
            ".apreserve_sidecar_zero:", 1
        )[1].split("    mov rax, [rel paging_aperture_token_counter]", 1)[0]
        self.assertIn("cmp qword [r15], 0", reserve_zero)
        self.assertIn("add r15, 8", reserve_zero)
        self.assertIn("dec ecx", reserve_zero)
        self.assertIn("jnz .apreserve_sidecar_zero", reserve_zero)
        self.assertLess(
            reserve_zero.index("cmp qword [r15], 0"),
            reserve_zero.index("add r15, 8"),
        )
        self.assertLess(
            reserve_zero.index("add r15, 8"),
            reserve_zero.index("dec ecx"),
        )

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
        self.assertIn(
            "mov ecx, PAGING_APERTURE_BUILD_SIDECAR_size / 8",
            sidecar_move,
        )
        self.assertLess(
            sidecar_move.index("mov ecx, PAGING_APERTURE_BUILD_SIDECAR_size / 8"),
            sidecar_move.index("rep movsq"),
        )

        sidecar_clear = release.split(
            ".aprelease_sidecar_no_copy:", 1
        )[1].split("dec dword [rel paging_aperture_registry_count]", 1)[0]
        self.assertIn("dec eax", sidecar_clear)
        self.assertIn("xor eax, eax", sidecar_clear)
        self.assertIn("mov ecx, PAGING_APERTURE_BUILD_SIDECAR_size / 8", sidecar_clear)
        self.assertIn("rep stosq", sidecar_clear)
        registry_count_decrement = release.index(
            "dec dword [rel paging_aperture_registry_count]"
        )
        self.assertLess(
            release.index("rep stosq", release.index(".aprelease_sidecar_no_copy:")),
            registry_count_decrement,
        )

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
            ".space_info:", ".space_generation:", ".space_context:",
            ".manifest_generation:", ".manifest_fingerprint:", ".manifest_hash:", ".journal_pointer:",
            ".journal_capacity:", ".journal_count:", ".allocator_info:",
            ".allocator_generation:", ".allocate_callback:",
            ".release_callback:", ".allocate_cookie:", ".release_cookie:",
        ):
            self.assertIn(field, sidecar)
        self.assertIn("PAGING_APERTURE_BUILD_SIDECAR_size != 184", APERTURE_ABI)
        self.assertIn(
            "PAGING_APERTURE_MAX_RESERVATIONS * PAGING_APERTURE_BUILD_SIDECAR_size",
            PAGING_SPACE_SOURCE,
        )
        self.assertIn("zero until lifecycle code is wired", PAGING_SPACE_SOURCE)

    def test_address_space_mapping_owner_context_abi_offsets_are_pinned(self) -> None:
        self.assertIn("ADDRESS_SPACE_MAPPING_OWNER_CONTEXT_size != 24", ADDRESS_SPACE_BUILD_ABI)
        for field, offset in (
            ("allocator_info", 0),
            ("boot_map_context", 8),
            ("flags", 16),
            ("reserved", 20),
        ):
            self.assertIn(
                f"ADDRESS_SPACE_MAPPING_OWNER_CONTEXT.{field} != {offset}",
                ADDRESS_SPACE_BUILD_ABI,
            )

    def test_address_space_build_info_abi_offsets_are_pinned(self) -> None:
        self.assertIn("ADDRESS_SPACE_BUILD_INFO_size != 32", ADDRESS_SPACE_BUILD_ABI)
        for field, offset in (
            ("flags", 0),
            ("last_error", 4),
            ("root_physical", 8),
            ("direct_error", 16),
            ("boot_error", 20),
            ("sealed_generation", 24),
        ):
            self.assertIn(
                f"ADDRESS_SPACE_BUILD_INFO.{field} != {offset}",
                ADDRESS_SPACE_BUILD_ABI,
            )

    def test_address_space_activation_report_abi_offsets_are_pinned(self) -> None:
        self.assertIn("ADDRESS_SPACE_ACTIVATION_REPORT_size != 48", ADDRESS_SPACE_BUILD_ABI)
        for field, offset in (
            ("flags", 0),
            ("last_error", 4),
            ("root_physical", 8),
            ("space_generation", 16),
            ("allocator_generation", 24),
            ("activation_generation", 32),
            ("required_cr3_flush", 40),
            ("pcid", 44),
        ):
            self.assertIn(
                f"ADDRESS_SPACE_ACTIVATION_REPORT.{field} != {offset}",
                ADDRESS_SPACE_BUILD_ABI,
            )

    def test_address_space_build_context_abi_offsets_are_pinned(self) -> None:
        context = ADDRESS_SPACE_BUILD_ABI.split(
            "struc ADDRESS_SPACE_BUILD_CONTEXT", 1
        )[1].split("endstruc", 1)[0]
        self.assertIn("ADDRESS_SPACE_BUILD_CONTEXT_size != 80", ADDRESS_SPACE_BUILD_ABI)
        for field, offset in (
            ("direct_map_context", 0),
            ("boot_map_context", 8),
            ("build_info", 16),
            ("flags", 24),
            ("reserved", 28),
            ("paging_space_info", 32),
            ("paging_space_context", 40),
            ("activation_report", 48),
            ("root_set", 56),
            ("root_descriptor", 64),
            ("mapping_owner_context", 72),
        ):
            self.assertIn(
                f"ADDRESS_SPACE_BUILD_CONTEXT.{field} != {offset}",
                ADDRESS_SPACE_BUILD_ABI,
            )

    def test_build_reservation_request_abi_is_immutable_and_bounded(self) -> None:
        self.assertIn(
            "%define PAGING_APERTURE_BUILD_REQUEST_VALID (1 << 0)", APERTURE_ABI
        )
        request = APERTURE_ABI.split(
            "struc PAGING_APERTURE_BUILD_REQUEST", 1
        )[1].split("endstruc", 1)[0]
        fields = (
            ".build_context:", ".build_info:", ".root_set_pointer:",
            ".space_info:", ".space_context:", ".allocator_info:",
            ".manifest_pointer:", ".journal_pointer:",
            ".allocate_callback:", ".release_callback:",
            ".allocate_cookie:", ".release_cookie:",
            ".root_physical:", ".virtual_base:", ".space_generation:",
            ".allocator_generation:", ".manifest_generation:",
            ".manifest_fingerprint:", ".manifest_hash:",
            ".manifest_count:", ".journal_capacity:",
            ".flags:", ".reserved:",
        )
        positions = [request.index(field) for field in fields]
        self.assertEqual(positions, sorted(positions))
        self.assertIn("PAGING_APERTURE_BUILD_REQUEST_size != 168", APERTURE_ABI)
        for field, offset in (
            ("build_context", 0),
            ("build_info", 8),
            ("root_set_pointer", 16),
            ("space_info", 24),
            ("space_context", 32),
            ("allocator_info", 40),
            ("manifest_pointer", 48),
            ("journal_pointer", 56),
            ("allocate_callback", 64),
            ("release_callback", 72),
            ("allocate_cookie", 80),
            ("release_cookie", 88),
            ("root_physical", 96),
            ("virtual_base", 104),
            ("space_generation", 112),
            ("allocator_generation", 120),
            ("manifest_generation", 128),
            ("manifest_fingerprint", 136),
            ("manifest_hash", 144),
            ("manifest_count", 152),
            ("journal_capacity", 156),
            ("flags", 160),
            ("reserved", 164),
        ):
            self.assertIn(
                f"PAGING_APERTURE_BUILD_REQUEST.{field} != {offset}",
                APERTURE_ABI,
            )
        self.assertIn("only the publisher may mint the capability", APERTURE_ABI)

    def test_build_reservation_request_declared_field_widths_match_abi_size(self) -> None:
        request = APERTURE_ABI.split(
            "struc PAGING_APERTURE_BUILD_REQUEST", 1
        )[1].split("endstruc", 1)[0]
        declarations = [
            line.strip() for line in request.splitlines()
            if "resq" in line or "resd" in line
        ]
        self.assertEqual(len(declarations), 23)
        qwords = sum("resq" in line for line in declarations)
        dwords = sum("resd" in line for line in declarations)
        self.assertEqual((qwords, dwords), (19, 4))
        self.assertEqual(qwords * 8 + dwords * 4, 168)
        self.assertTrue(all("resq 1" in line or "resd 1" in line for line in declarations))

    def test_construction_sidecar_allocator_and_context_identity_are_part_of_184_byte_abi(self) -> None:
        sidecar = APERTURE_ABI.split(
            "struc PAGING_APERTURE_BUILD_SIDECAR", 1
        )[1].split("endstruc", 1)[0]
        allocator = sidecar.index(".allocator_info:")
        generation = sidecar.index(".allocator_generation:")
        allocate_callback = sidecar.index(".allocate_callback:")
        self.assertLess(allocator, generation)
        self.assertLess(generation, allocate_callback)
        self.assertIn(
            '%error "PAGING_APERTURE_BUILD_SIDECAR must remain exactly 184 bytes"',
            APERTURE_ABI,
        )
        for field, offset in (
            ("state", 0),
            ("reserved", 4),
            ("capability", 8),
            ("root_physical", 16),
            ("root_set_pointer", 24),
            ("root_set_generation", 32),
            ("build_context", 40),
            ("build_info", 48),
            ("build_sealed_generation", 56),
            ("space_info", 64),
            ("space_generation", 72),
            ("manifest_generation", 80),
            ("manifest_fingerprint", 88),
            ("manifest_hash", 96),
            ("manifest_count", 104),
            ("journal_capacity", 108),
            ("journal_pointer", 112),
            ("journal_count", 120),
            ("reserved2", 124),
            ("allocator_info", 128),
            ("allocator_generation", 136),
            ("allocate_callback", 144),
            ("release_callback", 152),
            ("allocate_cookie", 160),
            ("release_cookie", 168),
            ("space_context", 176),
        ):
            self.assertIn(
                f"PAGING_APERTURE_BUILD_SIDECAR.{field} != {offset}",
                APERTURE_ABI,
            )
        self.assertNotIn(
            '%error "PAGING_APERTURE_BUILD_SIDECAR must remain exactly 160 bytes"',
            APERTURE_ABI,
        )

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


if __name__ == "__main__":
    unittest.main(verbosity=2)
