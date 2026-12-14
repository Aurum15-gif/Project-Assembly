#!/usr/bin/env python3
"""Reference and source-contract tests for AP low-page/root validation."""
from __future__ import annotations

from dataclasses import dataclass, replace
from pathlib import Path
import unittest

ROOT = Path(__file__).resolve().parents[1]
ABI = (ROOT / "include/ap_trampoline.inc").read_text()
VALIDATOR = (ROOT / "kernel/cpu/ap_trampoline_validate.asm").read_text()
PREPARE = (ROOT / "kernel/cpu/ap_trampoline_prepare.asm").read_text()
BUILD = (ROOT / "build.sh").read_text()
MAKE = (ROOT / "Makefile").read_text()
ENTRY = (ROOT / "kernel/entry.asm").read_text()
VALIDATOR = (ROOT / "kernel/cpu/ap_trampoline_validate.asm").read_text()

PAGE_SIZE = 4096
PAGE_BASE = 0x8000
ROOT_PHYSICAL = 0x200000
WB = 8

EFI_LOADER_DATA = 2
EFI_MEMORY_WB = 1 << 3
EFI_MEMORY_RP = 1 << 9
EFI_MEMORY_WP = 1 << 8
EFI_MEMORY_RO = 1 << 13
EFI_MEMORY_NV = 1 << 11
EFI_MEMORY_SP = 1 << 14
EFI_MEMORY_CPU_CRYPTO = 1 << 15
EFI_MEMORY_HOT_PLUGGABLE = 1 << 16
EFI_MEMORY_XP = 1 << 10
EFI_MEMORY_ISA_VALID = 1 << 62

PAGE_OWNER_KERNEL = 1
PAGE_OWNER_AP_STACK = 6
PAGE_OWNER_AP_CPU_LOCAL = 7
PAGE_OWNER_GENERIC = 5
MIN_STACK_BYTES = PAGE_SIZE
MAX_STACK_BYTES = 16 * PAGE_SIZE
MAX_CPU_LOCAL_BYTES = 4 * PAGE_SIZE

PRESENT = 1 << 0
WRITABLE = 1 << 1
USER = 1 << 2
NX = 1 << 3

RES_KERNEL = 1
RES_BOOTINFO = 2
RES_MAP = 3
RES_FRAMEBUFFER = 4
RES_AP_TRAMPOLINE = 5


class Reject(ValueError):
    pass


@dataclass(frozen=True)
class Descriptor:
    kind: int = EFI_LOADER_DATA
    base: int = PAGE_BASE
    length: int = PAGE_SIZE
    attributes: int = EFI_MEMORY_WB
    valid: bool = True
    map_eligible: bool = True


@dataclass(frozen=True)
class Reservation:
    kind: int
    base: int
    length: int
    valid: bool = True


@dataclass(frozen=True)
class Walk:
    physical: int
    page_size: int = PAGE_SIZE
    flags: int = PRESENT | WRITABLE
    pat_index: int = 0
    effective_wb: bool = True


@dataclass(frozen=True)
class OwnerRange:
    base: int
    page_count: int
    owner_id: int
    valid: bool = True


@dataclass(frozen=True)
class Request:
    image_physical: int = PAGE_BASE
    root_physical: int = ROOT_PHYSICAL
    root_generation: int = 7
    virtual_bits: int = 48
    stack_top: int = 0xFFFF800000010000
    entry: int = 0xFFFF800000020000
    cpu_local: int = 0xFFFF800000030040


@dataclass(frozen=True)
class APState:
    features: frozenset[str] = frozenset({"msr", "mtrr", "pat", "pae", "long-mode", "nx"})
    bsp_apic_id: int = 0
    lock_owner_apic_id: int = 0
    global_lock_held: bool = True
    interrupts_enabled: bool = False
    root_physical: int = ROOT_PHYSICAL
    physical_bits: int = 48
    virtual_bits: int = 48
    pat0_wb: bool = True
    mtrr_valid: bool = True
    non_wb_pages: tuple[int, ...] = ()


@dataclass(frozen=True)
class Context:
    boot_magic_ok: bool = True
    boot_version: int = 2
    boot_size: int = 176
    boot_flags: int = 4
    boot_trampoline_base: int = PAGE_BASE
    boot_trampoline_size: int = PAGE_SIZE
    inventory_flags: int = 1
    inventory_reserved0: int = 0
    descriptor_count: int = 1
    valid_count: int = 1
    stored_count: int = 1
    ranges_capacity: int = 1
    descriptors: tuple[Descriptor, ...] = (Descriptor(),)
    reservation_count: int = 5
    reservations_capacity: int = 5
    reservations: tuple[Reservation, ...] = (
        Reservation(RES_KERNEL, 0x200000, 0x3FF810),
        Reservation(RES_BOOTINFO, 0x9000, 0x1000),
        Reservation(RES_MAP, 0xA000, 0x10000),
        Reservation(RES_FRAMEBUFFER, 0xE0000000, 0x100000),
        Reservation(RES_AP_TRAMPOLINE, PAGE_BASE, PAGE_SIZE),
    )
    target_paging_valid: bool = True
    target_paging_flags: int = 3
    target_paging_reserved: int = 0
    target_cr0: int = (1 << 31) | 1
    target_cr4: int = 1 << 5
    target_efer: int = (1 << 8) | (1 << 10) | (1 << 11)
    target_root_physical: int = ROOT_PHYSICAL
    target_physical_bits: int = 48
    target_virtual_bits: int = 48
    target_levels: int = 4
    la57: bool = False
    expected_root_generation: int = 7
    resolver_available: bool = True
    allocator_valid: bool = True
    allocator_generation: int = 19
    expected_allocator_generation: int = 19
    stack_size: int = 2 * PAGE_SIZE
    cpu_local_size: int = 128
    entry_code_base: int = 0xFFFF800000020000
    entry_code_size: int = 512
    owner_ledger_valid: bool = True
    owner_ranges: tuple[OwnerRange, ...] = (
        OwnerRange(0x500000, 2, PAGE_OWNER_AP_STACK),
        OwnerRange(0x600000, 1, PAGE_OWNER_AP_CPU_LOCAL),
    )
    walks: tuple[tuple[int, Walk], ...] = (
        (PAGE_BASE, Walk(PAGE_BASE, PAGE_SIZE, PRESENT | WRITABLE)),
        (0xFFFF800000020000, Walk(0x400000, PAGE_SIZE, PRESENT)),
        (0xFFFF80000000E000, Walk(0x500000, PAGE_SIZE, PRESENT | WRITABLE | NX)),
        (0xFFFF80000000F000, Walk(0x501000, PAGE_SIZE, PRESENT | WRITABLE | NX)),
        (0xFFFF800000030000, Walk(0x600000, PAGE_SIZE, PRESENT | WRITABLE | NX)),
    )


def _fail(condition: bool, reason: str) -> None:
    if not condition:
        raise Reject(reason)


def _walk_map(context: Context) -> dict[int, Walk]:
    return dict(context.walks)


def _walk(context: Context, address: int) -> Walk:
    _fail(context.resolver_available, "resolver")
    result = _walk_map(context).get(address & ~(PAGE_SIZE - 1))
    _fail(result is not None, "not-present")
    assert result is not None
    return result


def _canonical(address: int, width: int) -> bool:
    if not 0 <= address < (1 << 64):
        return False
    low_mask = (1 << width) - 1
    low = address & low_mask
    sign_bit = 1 << (width - 1)
    expected = low | (((1 << 64) - 1) ^ low_mask) if low & sign_bit else low
    return address == expected


def _validate_owned_extent(
    request: Request,
    context: Context,
    base: int,
    size: int,
    expected_owner: int,
    permission_reason: str,
    cache_reason: str,
    expected_permissions: int = PRESENT | WRITABLE | NX,
) -> None:
    _fail(context.allocator_valid and context.owner_ledger_valid, "allocator-ledger")
    _fail(context.expected_allocator_generation > 0, "allocator-generation")
    _fail(context.allocator_generation == context.expected_allocator_generation, "allocator-generation")
    _fail(size > 0 and base > 0, "extent-range")
    end = base + size
    _fail(end < (1 << 64) and end > base, "extent-overflow")
    first_page = base & ~(PAGE_SIZE - 1)
    last_page = (end + PAGE_SIZE - 1) & ~(PAGE_SIZE - 1)
    _fail(last_page < (1 << 64) and first_page < last_page, "extent-rounding")
    _fail(_canonical(first_page, request.virtual_bits), "extent-canonical")
    _fail(_canonical(last_page - 1, request.virtual_bits), "extent-canonical")

    for virtual_page in range(first_page, last_page, PAGE_SIZE):
        walk = _walk(context, virtual_page)
        _fail((walk.flags & (PRESENT | WRITABLE | USER | NX)) == expected_permissions, permission_reason)
        _fail(walk.pat_index == 0 and walk.effective_wb, cache_reason)
        _fail(walk.physical > 0 and walk.physical % PAGE_SIZE == 0, "physical-page-alignment")
        physical_end = walk.physical + PAGE_SIZE
        _fail(physical_end < (1 << 64), "physical-page-overflow")
        if expected_owner == PAGE_OWNER_KERNEL:
            kernel_reservations = [r for r in context.reservations if r.kind == RES_KERNEL]
            _fail(len(kernel_reservations) == 1, "kernel-reservation")
            reservation = kernel_reservations[0]
            _fail(reservation.valid and reservation.base > 0 and
                  reservation.base % PAGE_SIZE == 0 and reservation.length > 0, "kernel-reservation")
            reservation_end = reservation.base + reservation.length
            _fail(reservation_end < (1 << 64), "kernel-reservation")
            _fail(reservation.base <= walk.physical and
                  reservation_end >= physical_end, "kernel-reservation")
        else:
            owners = []
            for owner in context.owner_ranges:
                _fail(owner.valid and owner.base > 0 and owner.base % PAGE_SIZE == 0 and owner.page_count > 0, "owner-ledger")
                owner_end = owner.base + owner.page_count * PAGE_SIZE
                _fail(owner_end < (1 << 64), "owner-ledger")
                if owner.base < physical_end and walk.physical < owner_end:
                    _fail(owner.base <= walk.physical and owner_end >= physical_end, "owner-partial")
                    owners.append(owner)
            _fail(len(owners) == 1 and owners[0].owner_id == expected_owner, "owner-mismatch")


def validate_local_cache(request: Request, context: Context, ap: APState) -> None:
    """Model AP-side capture and repeat validation using that CPU's own cache state."""
    required = {"msr", "mtrr", "pat", "pae", "long-mode", "nx"}
    _fail(required.issubset(ap.features), "ap-cache-features")
    _fail(not ap.interrupts_enabled, "ap-interrupts-enabled")
    _fail(ap.global_lock_held and ap.lock_owner_apic_id == ap.bsp_apic_id, "ap-bsp-lock-owner")
    _fail(ap.root_physical == request.root_physical == context.target_root_physical, "ap-active-root")
    _fail(ap.physical_bits == context.target_physical_bits, "ap-physical-width")
    _fail(ap.virtual_bits == request.virtual_bits == context.target_virtual_bits, "ap-virtual-width")
    _fail(ap.pat0_wb, "ap-pat0")
    _fail(ap.mtrr_valid, "ap-mtrr")
    local_walks = tuple(
        (va, replace(walk, effective_wb=walk.physical not in ap.non_wb_pages))
        for va, walk in context.walks
    )
    validate_root(request, replace(context, walks=local_walks))


def validate_page(request: Request, context: Context) -> None:
    """Model the concrete validate_page callback. Raises Reject on any gap."""
    _fail(0x1000 <= request.image_physical <= 0xFF000, "low-range")
    _fail(request.image_physical % PAGE_SIZE == 0, "alignment")
    _fail(context.boot_magic_ok, "boot-magic")
    _fail((context.boot_version, context.boot_size) == (2, 176), "boot-version")
    _fail(context.boot_flags & 4 != 0, "boot-flag")
    _fail(context.boot_trampoline_base == request.image_physical, "boot-base")
    _fail(context.boot_trampoline_size == PAGE_SIZE, "boot-size")

    _fail(context.inventory_flags == 1, "inventory-incomplete")
    _fail(context.inventory_reserved0 == 0, "inventory-reserved")
    _fail(
        context.descriptor_count == context.valid_count == context.stored_count,
        "descriptor-counts",
    )
    _fail(context.stored_count <= context.ranges_capacity <= 512, "range-capacity")
    _fail(len(context.descriptors) == context.stored_count, "descriptor-storage")
    page_end = request.image_physical + PAGE_SIZE
    _fail(page_end < (1 << 64), "page-overflow")
    owners = 0
    disallowed_attrs = (
        EFI_MEMORY_RP | EFI_MEMORY_WP | EFI_MEMORY_RO | EFI_MEMORY_NV | EFI_MEMORY_XP
        | EFI_MEMORY_SP | EFI_MEMORY_CPU_CRYPTO | EFI_MEMORY_HOT_PLUGGABLE
        | EFI_MEMORY_ISA_VALID
    )
    for descriptor in context.descriptors:
        _fail(descriptor.valid, "descriptor-invalid")
        _fail(descriptor.base % PAGE_SIZE == 0 and descriptor.length > 0 and descriptor.length % PAGE_SIZE == 0, "descriptor-range")
        end = descriptor.base + descriptor.length
        _fail(end < (1 << 64), "descriptor-overflow")
        if descriptor.base < page_end and request.image_physical < end:
            _fail(descriptor.base <= request.image_physical and end >= page_end, "descriptor-partial-overlap")
            _fail(descriptor.map_eligible, "descriptor-map-ineligible")
            _fail(descriptor.kind == EFI_LOADER_DATA, "descriptor-type")
            _fail((descriptor.attributes & EFI_MEMORY_WB) != 0, "descriptor-cache")
            _fail((descriptor.attributes & disallowed_attrs) == 0, "descriptor-attributes")
            owners += 1
    _fail(owners == 1, "descriptor-owner-count")

    _fail(context.reservation_count == 5, "reservation-count")
    _fail(5 <= context.reservations_capacity <= 5, "reservation-capacity")
    _fail(len(context.reservations) == context.reservation_count, "reservation-storage")
    seen: set[int] = set()
    ap_matches = 0
    for reservation in context.reservations:
        _fail(reservation.valid, "reservation-invalid")
        _fail(RES_KERNEL <= reservation.kind <= RES_AP_TRAMPOLINE, "reservation-kind")
        _fail(reservation.kind not in seen, "reservation-duplicate")
        seen.add(reservation.kind)
        _fail(reservation.base > 0 and reservation.length > 0, "reservation-range")
        end = reservation.base + reservation.length
        _fail(end < (1 << 64), "reservation-overflow")
        if reservation.kind == RES_AP_TRAMPOLINE:
            _fail(reservation.base == request.image_physical and reservation.length == PAGE_SIZE, "reservation-mismatch")
            ap_matches += 1
        else:
            _fail(not (reservation.base < page_end and request.image_physical < end), "reservation-overlap")
    _fail(seen == {1, 2, 3, 4, 5} and ap_matches == 1, "reservation-set")

    _fail(context.target_paging_valid, "root-invalid")
    _fail(context.target_paging_flags & 1 != 0 and context.target_paging_flags & 2 != 0 and context.target_paging_flags & ~0xFF == 0, "root-flags")
    _fail(context.target_paging_reserved == 0, "root-reserved")
    _fail(context.target_cr0 & ((1 << 31) | 1) == ((1 << 31) | 1), "root-cr0")
    _fail(context.target_cr0 & ((1 << 30) | (1 << 29)) == 0, "root-cache-mode")
    _fail(context.target_cr4 & (1 << 5) != 0, "root-pae")
    _fail(context.target_efer & ((1 << 8) | (1 << 10) | (1 << 11)) == ((1 << 8) | (1 << 10) | (1 << 11)), "root-efer")
    _fail(context.target_root_physical == request.root_physical, "root-physical")
    _fail(context.target_virtual_bits == request.virtual_bits, "root-width")
    _fail(context.expected_root_generation == request.root_generation, "root-generation")
    if context.target_levels == 4:
        _fail(context.target_virtual_bits == 48 and not context.la57 and context.target_cr4 & (1 << 12) == 0 and context.target_paging_flags & 4 == 0, "root-levels")
    elif context.target_levels == 5:
        _fail(context.target_virtual_bits == 57 and context.la57 and context.target_cr4 & (1 << 12) != 0 and context.target_paging_flags & 4 != 0, "root-levels")
    else:
        raise Reject("root-levels")

    identity = _walk(context, request.image_physical)
    _fail(identity.effective_wb, "effective-cache")
    _fail(identity.physical == request.image_physical, "identity-translation")
    _fail(identity.page_size == PAGE_SIZE, "identity-leaf-size")
    _fail((identity.flags & (PRESENT | WRITABLE | USER | NX)) == (PRESENT | WRITABLE), "identity-permissions")
    _fail(identity.pat_index == 0, "identity-cache")


def validate_root(request: Request, context: Context) -> None:
    """Model the concrete validate_root callback, including full owned extents."""
    validate_page(request, context)
    entry = _walk(context, request.entry)
    _fail((entry.flags & (PRESENT | USER | NX)) == PRESENT, "entry-permissions")
    _fail(entry.pat_index == 0, "entry-cache")
    _fail(entry.effective_wb, "entry-effective-cache")
    _fail(MIN_STACK_BYTES <= context.stack_size <= MAX_STACK_BYTES, "stack-size")
    _fail(context.stack_size % PAGE_SIZE == 0, "stack-size-alignment")
    _fail(request.stack_top % PAGE_SIZE == 0 and request.stack_top >= context.stack_size, "stack-top-alignment")
    stack_base = request.stack_top - context.stack_size
    _fail(1 <= context.cpu_local_size <= MAX_CPU_LOCAL_BYTES, "cpu-local-size")
    cpu_local_end = request.cpu_local + context.cpu_local_size
    _fail(cpu_local_end < (1 << 64) and cpu_local_end > request.cpu_local, "cpu-local-overflow")
    _fail(not (stack_base < cpu_local_end and request.cpu_local < request.stack_top), "extent-overlap")
    code_base = context.entry_code_base
    code_size = context.entry_code_size
    _fail(code_base > 0 and 0 < code_size <= 1024 * 1024, "entry-code-size")
    code_end = code_base + code_size
    _fail(code_end < (1 << 64) and code_end > code_base, "entry-code-overflow")
    _fail(code_base <= request.entry < code_end, "entry-outside-code")
    _fail(_canonical(code_base, request.virtual_bits) and _canonical(code_end - 1, request.virtual_bits), "entry-code-canonical")
    _fail(not (code_base < request.stack_top and stack_base < code_end), "entry-code-stack-overlap")
    _fail(not (code_base < cpu_local_end and request.cpu_local < code_end), "entry-code-cpu-local-overlap")
    _validate_owned_extent(
        request, context, code_base, code_size, PAGE_OWNER_KERNEL,
        "entry-code-permissions", "entry-code-cache", PRESENT,
    )
    _validate_owned_extent(
        request, context, stack_base, context.stack_size, PAGE_OWNER_AP_STACK,
        "stack-permissions", "stack-cache",
    )
    _validate_owned_extent(
        request, context, request.cpu_local, context.cpu_local_size, PAGE_OWNER_AP_CPU_LOCAL,
        "cpu-local-permissions", "cpu-local-cache",
    )


class ReferenceTests(unittest.TestCase):
    def test_complete_loader_owned_page_and_identity_leaf_pass(self):
        validate_page(Request(), Context())

    def test_complete_root_handoff_mappings_pass(self):
        validate_root(Request(), Context())

    def test_bootinfo_must_publish_page_flag_base_and_exact_size(self):
        for broken in (
            replace(Context(), boot_flags=0),
            replace(Context(), boot_trampoline_base=PAGE_BASE + PAGE_SIZE),
            replace(Context(), boot_trampoline_size=2 * PAGE_SIZE),
        ):
            with self.subTest(broken=broken):
                with self.assertRaises(Reject):
                    validate_page(Request(), broken)

    def test_rejects_partial_or_truncated_memory_inventory(self):
        with self.assertRaisesRegex(Reject, "inventory-incomplete"):
            validate_page(Request(), replace(Context(), inventory_flags=3))

    def test_rejects_nonzero_inventory_reserved_field(self):
        with self.assertRaisesRegex(Reject, "inventory-reserved"):
            validate_page(Request(), replace(Context(), inventory_reserved0=1))

    def test_rejects_mismatched_descriptor_counters(self):
        with self.assertRaisesRegex(Reject, "descriptor-counts"):
            validate_page(Request(), replace(Context(), valid_count=0))

    def test_accepts_descriptor_with_multiple_cache_capabilities_including_wb(self):
        descriptor = replace(Descriptor(), attributes=0xF)
        validate_page(Request(), replace(Context(), descriptors=(descriptor,)))

    def test_rejects_descriptor_with_unaligned_length(self):
        descriptor = replace(Descriptor(), length=PAGE_SIZE + 1)
        with self.assertRaisesRegex(Reject, "descriptor-range"):
            validate_page(Request(), replace(Context(), descriptors=(descriptor,)))

    def test_rejects_loader_page_not_owned_by_efi_loader_data(self):
        descriptor = replace(Descriptor(), kind=7)
        with self.assertRaisesRegex(Reject, "descriptor-type"):
            validate_page(Request(), replace(Context(), descriptors=(descriptor,)))

    def test_rejects_second_overlapping_memory_descriptor(self):
        descriptors = (Descriptor(), Descriptor(base=PAGE_BASE, length=2 * PAGE_SIZE))
        ctx = replace(Context(), descriptor_count=2, valid_count=2, stored_count=2, ranges_capacity=2, descriptors=descriptors)
        with self.assertRaisesRegex(Reject, "descriptor-owner-count"):
            validate_page(Request(), ctx)

    def test_ignores_unrelated_map_ineligible_descriptors(self):
        descriptors = (
            Descriptor(),
            Descriptor(kind=11, base=0x2000000, length=PAGE_SIZE,
                       attributes=0, map_eligible=False),
        )
        ctx = replace(
            Context(), descriptor_count=2, valid_count=2, stored_count=2,
            ranges_capacity=2, descriptors=descriptors,
        )
        validate_page(Request(), ctx)

    def test_rejects_map_ineligible_trampoline_owner(self):
        descriptor = replace(Descriptor(), map_eligible=False)
        with self.assertRaisesRegex(Reject, "descriptor-map-ineligible"):
            validate_page(Request(), replace(Context(), descriptors=(descriptor,)))

    def test_rejects_non_wb_or_special_memory_attributes(self):
        for attributes, reason in ((0, "descriptor-cache"), (EFI_MEMORY_WB | EFI_MEMORY_RP, "descriptor-attributes"), (EFI_MEMORY_WB | EFI_MEMORY_NV, "descriptor-attributes"), (EFI_MEMORY_WB | EFI_MEMORY_XP, "descriptor-attributes")):
            descriptor = replace(Descriptor(), attributes=attributes)
            with self.subTest(attributes=attributes):
                with self.assertRaisesRegex(Reject, reason):
                    validate_page(Request(), replace(Context(), descriptors=(descriptor,)))

    def test_requires_exact_ap_reservation(self):
        reservations = tuple(r for r in Context().reservations if r.kind != RES_AP_TRAMPOLINE)
        ctx = replace(Context(), reservations=reservations, reservation_count=4, reservations_capacity=4)
        with self.assertRaisesRegex(Reject, "reservation-count"):
            validate_page(Request(), ctx)

    def test_rejects_duplicate_reservation_kind(self):
        rows = list(Context().reservations)
        rows[-1] = replace(rows[-1], kind=RES_KERNEL)
        with self.assertRaisesRegex(Reject, "reservation-duplicate"):
            validate_page(Request(), replace(Context(), reservations=tuple(rows)))

    def test_rejects_reservation_that_overlaps_sipi_page(self):
        rows = list(Context().reservations)
        rows[0] = replace(rows[0], base=PAGE_BASE - 0x800, length=0x1000)
        with self.assertRaisesRegex(Reject, "reservation-overlap"):
            validate_page(Request(), replace(Context(), reservations=tuple(rows)))

    def test_rejects_mismatched_ap_reservation_length(self):
        rows = list(Context().reservations)
        rows[-1] = replace(rows[-1], length=2 * PAGE_SIZE)
        with self.assertRaisesRegex(Reject, "reservation-mismatch"):
            validate_page(Request(), replace(Context(), reservations=tuple(rows)))

    def test_valid_five_level_target_snapshot_passes(self):
        request = replace(Request(), virtual_bits=57)
        context = replace(
            Context(), target_virtual_bits=57, target_levels=5, la57=True,
            target_paging_flags=3 | 4, target_cr4=(1 << 5) | (1 << 12),
        )
        validate_root(request, context)

    def test_root_snapshot_must_match_physical_root_width_and_generation(self):
        changes = (
            replace(Context(), target_root_physical=ROOT_PHYSICAL + PAGE_SIZE),
            replace(Context(), target_virtual_bits=57, target_levels=5, la57=True),
            replace(Context(), expected_root_generation=8),
        )
        for ctx in changes:
            with self.subTest(ctx=ctx):
                with self.assertRaises(Reject):
                    validate_page(Request(), ctx)

    def test_target_snapshot_must_describe_long_mode_pae_and_nxe(self):
        for ctx in (replace(Context(), target_cr0=0), replace(Context(), target_cr0=(1 << 31) | 1 | (1 << 30)), replace(Context(), target_cr4=0), replace(Context(), target_efer=1 << 10)):
            with self.subTest(ctx=ctx), self.assertRaises(Reject):
                validate_page(Request(), ctx)

    def test_rejects_unknown_target_flags_and_nonzero_reserved(self):
        for ctx in (replace(Context(), target_paging_flags=1 << 12), replace(Context(), target_paging_reserved=1)):
            with self.subTest(ctx=ctx), self.assertRaises(Reject):
                validate_page(Request(), ctx)

    def test_rejects_missing_resolver_or_invalid_target_snapshot(self):
        for ctx in (replace(Context(), resolver_available=False), replace(Context(), target_paging_valid=False)):
            with self.subTest(ctx=ctx):
                with self.assertRaises(Reject):
                    validate_page(Request(), ctx)

    def test_identity_mapping_must_translate_to_exact_page_as_one_4k_leaf(self):
        for walk in (
            Walk(PAGE_BASE + PAGE_SIZE, PAGE_SIZE),
            Walk(PAGE_BASE, 2 * 1024 * 1024),
        ):
            rows = dict(Context().walks)
            rows[PAGE_BASE] = walk
            with self.subTest(walk=walk):
                with self.assertRaises(Reject):
                    validate_page(Request(), replace(Context(), walks=tuple(rows.items())))

    def test_effective_wb_requires_the_captured_cache_policy_to_pass(self):
        rows = dict(Context().walks)
        rows[PAGE_BASE] = replace(rows[PAGE_BASE], effective_wb=False)
        with self.assertRaisesRegex(Reject, "effective-cache"):
            validate_page(Request(), replace(Context(), walks=tuple(rows.items())))

    def test_entry_stack_and_cpu_local_each_require_effective_wb(self):
        for address, reason in ((Request().entry, "entry-effective-cache"), (Request().stack_top - 2 * PAGE_SIZE, "stack-cache"), (Request().cpu_local & ~(PAGE_SIZE - 1), "cpu-local-cache")):
            rows = dict(Context().walks)
            rows[address] = replace(rows[address], effective_wb=False)
            with self.subTest(address=address), self.assertRaisesRegex(Reject, reason):
                validate_root(Request(), replace(Context(), walks=tuple(rows.items())))

    def test_identity_mapping_requires_rw_supervisor_executable_wb(self):
        for walk in (
            Walk(PAGE_BASE, PAGE_SIZE, PRESENT),
            Walk(PAGE_BASE, PAGE_SIZE, PRESENT | WRITABLE | USER),
            Walk(PAGE_BASE, PAGE_SIZE, PRESENT | WRITABLE | NX),
            Walk(PAGE_BASE, PAGE_SIZE, PRESENT | WRITABLE, 1),
        ):
            rows = dict(Context().walks)
            rows[PAGE_BASE] = walk
            with self.subTest(walk=walk):
                with self.assertRaises(Reject):
                    validate_page(Request(), replace(Context(), walks=tuple(rows.items())))

    def test_large_page_leaf_with_pat_index_zero_is_allowed_for_handoff_probe(self):
        rows = dict(Context().walks)
        rows[Request().entry] = Walk(0x400000, 2 * 1024 * 1024, PRESENT)
        rows[Request().stack_top - 2 * PAGE_SIZE] = Walk(0x500000, 2 * 1024 * 1024, PRESENT | WRITABLE | NX)
        rows[Request().stack_top - PAGE_SIZE] = Walk(0x501000, 2 * 1024 * 1024, PRESENT | WRITABLE | NX)
        rows[Request().cpu_local & ~(PAGE_SIZE - 1)] = Walk(0x600000, 2 * 1024 * 1024, PRESENT | WRITABLE | NX)
        validate_root(Request(), replace(Context(), walks=tuple(rows.items())))

    def test_entry_must_be_executable_supervisor_wb(self):
        for flags in (PRESENT | NX, PRESENT | USER, WRITABLE):
            rows = dict(Context().walks)
            rows[Request().entry] = Walk(0x400000, PAGE_SIZE, flags)
            with self.subTest(flags=flags):
                with self.assertRaises(Reject):
                    validate_root(Request(), replace(Context(), walks=tuple(rows.items())))

    def test_stack_must_be_writable_supervisor_nx_wb(self):
        address = Request().stack_top - 2 * PAGE_SIZE
        for flags in (PRESENT, PRESENT | WRITABLE, PRESENT | WRITABLE | USER | NX):
            rows = dict(Context().walks)
            rows[address] = Walk(0x500FFF, PAGE_SIZE, flags)
            with self.subTest(flags=flags):
                with self.assertRaises(Reject):
                    validate_root(Request(), replace(Context(), walks=tuple(rows.items())))

    def test_cpu_local_must_be_writable_supervisor_nx_wb(self):
        address = Request().cpu_local & ~(PAGE_SIZE - 1)
        rows = dict(Context().walks)
        rows[address] = Walk(0x600000, PAGE_SIZE, PRESENT | WRITABLE)
        with self.assertRaisesRegex(Reject, "cpu-local-permissions"):
            validate_root(Request(), replace(Context(), walks=tuple(rows.items())))

    def test_every_stack_page_must_be_present_and_policy_correct(self):
        second_stack_page = Request().stack_top - PAGE_SIZE
        rows = dict(Context().walks)
        del rows[second_stack_page]
        with self.assertRaisesRegex(Reject, "not-present"):
            validate_root(Request(), replace(Context(), walks=tuple(rows.items())))

        rows = dict(Context().walks)
        rows[second_stack_page] = replace(rows[second_stack_page], flags=PRESENT | WRITABLE | USER | NX)
        with self.assertRaisesRegex(Reject, "stack-permissions"):
            validate_root(Request(), replace(Context(), walks=tuple(rows.items())))

    def test_each_stack_page_requires_the_dedicated_allocator_owner(self):
        owners = (
            OwnerRange(0x500000, 1, PAGE_OWNER_AP_STACK),
            OwnerRange(0x501000, 1, PAGE_OWNER_GENERIC),
            OwnerRange(0x600000, 1, PAGE_OWNER_AP_CPU_LOCAL),
        )
        with self.assertRaisesRegex(Reject, "owner-mismatch"):
            validate_root(Request(), replace(Context(), owner_ranges=owners))

    def test_cpu_local_extent_crossing_page_boundary_checks_both_pages(self):
        request = replace(Request(), cpu_local=0xFFFF800000030FF0)
        rows = dict(Context().walks)
        rows[0xFFFF800000031000] = Walk(0x601000, PAGE_SIZE, PRESENT | WRITABLE | NX)
        owners = (
            OwnerRange(0x500000, 2, PAGE_OWNER_AP_STACK),
            OwnerRange(0x600000, 2, PAGE_OWNER_AP_CPU_LOCAL),
        )
        context = replace(Context(), cpu_local_size=64, owner_ranges=owners, walks=tuple(rows.items()))
        validate_root(request, context)

    def test_cpu_local_second_page_must_have_matching_owner_and_permissions(self):
        request = replace(Request(), cpu_local=0xFFFF800000030FF0)
        rows = dict(Context().walks)
        rows[0xFFFF800000031000] = Walk(0x601000, PAGE_SIZE, PRESENT | WRITABLE | NX)
        owners = (
            OwnerRange(0x500000, 2, PAGE_OWNER_AP_STACK),
            OwnerRange(0x600000, 1, PAGE_OWNER_AP_CPU_LOCAL),
        )
        with self.assertRaisesRegex(Reject, "owner-mismatch"):
            validate_root(request, replace(Context(), cpu_local_size=64, owner_ranges=owners, walks=tuple(rows.items())))

        owners = (
            OwnerRange(0x500000, 2, PAGE_OWNER_AP_STACK),
            OwnerRange(0x600000, 2, PAGE_OWNER_AP_CPU_LOCAL),
        )
        rows[0xFFFF800000031000] = replace(rows[0xFFFF800000031000], flags=PRESENT | WRITABLE)
        with self.assertRaisesRegex(Reject, "cpu-local-permissions"):
            validate_root(request, replace(Context(), cpu_local_size=64, owner_ranges=owners, walks=tuple(rows.items())))

    def test_complete_entry_code_extent_requires_kernel_reservation_and_rx_wb_pages(self):
        request = replace(Request(), entry=0xFFFF800000020100)
        context = replace(Context(), entry_code_base=0xFFFF800000020000, entry_code_size=0x1800,
                          walks=Context().walks + ((0xFFFF800000021000, Walk(0x401000, PAGE_SIZE, PRESENT)),))
        validate_root(request, context)

    def test_accepts_non_page_rounded_kernel_reservation_length(self):
        reservations = (
            Reservation(RES_KERNEL, 0x200000, 0x201810),
            *Context().reservations[1:],
        )
        validate_root(Request(), replace(Context(), reservations=reservations))

    def test_entry_code_extent_checks_every_interior_page(self):
        request = replace(Request(), entry=0xFFFF800000020100)
        rows = dict(Context().walks)
        rows[0xFFFF800000021000] = Walk(0x401000, PAGE_SIZE, PRESENT | NX)
        context = replace(Context(), entry_code_size=0x1800, walks=tuple(rows.items()))
        with self.assertRaisesRegex(Reject, "entry-code-permissions"):
            validate_root(request, context)

    def test_entry_code_extent_requires_read_only_supervisor_executable_mapping(self):
        rows = dict(Context().walks)
        rows[Request().entry] = Walk(0x400000, PAGE_SIZE, PRESENT | WRITABLE)
        with self.assertRaisesRegex(Reject, "entry-code-permissions"):
            validate_root(Request(), replace(Context(), walks=tuple(rows.items())))

    def test_ap_local_cache_gate_uses_the_executing_cpus_own_state(self):
        validate_local_cache(Request(), Context(), APState())

    def test_ap_local_cache_gate_rejects_missing_cpu_cache_features(self):
        ap = replace(APState(), features=frozenset({"msr", "pat", "pae", "long-mode", "nx"}))
        with self.assertRaisesRegex(Reject, "ap-cache-features"):
            validate_local_cache(Request(), Context(), ap)

    def test_ap_local_cache_gate_rejects_incompatible_root_or_width(self):
        for ap, reason in (
            (replace(APState(), root_physical=ROOT_PHYSICAL + PAGE_SIZE), "ap-active-root"),
            (replace(APState(), physical_bits=46), "ap-physical-width"),
            (replace(APState(), virtual_bits=57), "ap-virtual-width"),
        ):
            with self.subTest(ap=ap), self.assertRaisesRegex(Reject, reason):
                validate_local_cache(Request(), Context(), ap)

    def test_ap_local_cache_gate_requires_interrupts_off_and_bsp_lock_owner(self):
        for ap, reason in (
            (replace(APState(), interrupts_enabled=True), "ap-interrupts-enabled"),
            (replace(APState(), global_lock_held=False), "ap-bsp-lock-owner"),
            (replace(APState(), lock_owner_apic_id=1), "ap-bsp-lock-owner"),
        ):
            with self.subTest(ap=ap), self.assertRaisesRegex(Reject, reason):
                validate_local_cache(Request(), Context(), ap)

    def test_ap_local_cache_gate_rejects_non_wb_pat_or_mtrr_state(self):
        with self.assertRaisesRegex(Reject, "ap-pat0"):
            validate_local_cache(Request(), Context(), replace(APState(), pat0_wb=False))
        with self.assertRaisesRegex(Reject, "ap-mtrr"):
            validate_local_cache(Request(), Context(), replace(APState(), mtrr_valid=False))

    def test_ap_local_cache_gate_rechecks_every_resource_under_local_mtrrs(self):
        ap = replace(APState(), non_wb_pages=(0x401000,))
        request = replace(Request(), entry=Request().entry + 0x100)
        context = replace(Context(), entry_code_size=0x1800,
                          walks=Context().walks + ((0xFFFF800000021000, Walk(0x401000, PAGE_SIZE, PRESENT)),))
        with self.assertRaisesRegex(Reject, "entry-code-cache"):
            validate_local_cache(request, context, ap)

    def test_entry_code_extent_requires_full_kernel_reservation_coverage(self):
        without_kernel = tuple(r for r in Context().reservations if r.kind != RES_KERNEL)
        with self.assertRaisesRegex(Reject, "reservation-storage"):
            validate_root(Request(), replace(Context(), reservations=without_kernel))

        for reservation in (
            Reservation(RES_KERNEL, 0x400000, PAGE_SIZE - 1),
            Reservation(RES_KERNEL, 0x401000, PAGE_SIZE),
        ):
            reservations = (reservation,) + tuple(
                r for r in Context().reservations if r.kind != RES_KERNEL
            )
            with self.subTest(reservation=reservation), self.assertRaisesRegex(Reject, "kernel-reservation"):
                validate_root(Request(), replace(Context(), reservations=reservations))

    def test_entry_must_be_inside_declared_code_extent(self):
        request = replace(Request(), entry=Request().entry + 128)
        with self.assertRaisesRegex(Reject, "entry-outside-code"):
            validate_root(request, replace(Context(), entry_code_size=128))

    def test_code_extent_rejects_overlap_with_stack_or_cpu_local(self):
        with self.assertRaisesRegex(Reject, "entry-code-stack-overlap"):
            validate_root(Request(), replace(Context(), entry_code_base=Request().stack_top - PAGE_SIZE, entry_code_size=0x12000))
        with self.assertRaisesRegex(Reject, "entry-code-cpu-local-overlap"):
            validate_root(Request(), replace(Context(), entry_code_size=0x11000))

    def test_code_extent_rejects_zero_oversized_wrapping_and_noncanonical_ranges(self):
        for context in (
            replace(Context(), entry_code_size=0),
            replace(Context(), entry_code_size=1024 * 1024 + 1),
            replace(Context(), entry_code_base=0xFFFFFFFFFFFFFF00, entry_code_size=512),
            replace(Context(), entry_code_base=0x0000800000000000, entry_code_size=512),
            # The first byte is canonical, but the final occupied byte crosses
            # from the lower canonical half into the noncanonical hole.
            replace(Context(), entry_code_base=0x00007FFFFFFFF000, entry_code_size=8192),
        ):
            with self.subTest(context=context), self.assertRaises(Reject):
                validate_root(Request(), context)

    def test_rejects_unbounded_or_misaligned_stack_extent(self):
        for context in (
            replace(Context(), stack_size=0),
            replace(Context(), stack_size=PAGE_SIZE - 1),
            replace(Context(), stack_size=MAX_STACK_BYTES + PAGE_SIZE),
        ):
            with self.subTest(context=context), self.assertRaises(Reject):
                validate_root(Request(), context)
        with self.assertRaisesRegex(Reject, "stack-top-alignment"):
            validate_root(replace(Request(), stack_top=Request().stack_top - 16), Context())

    def test_rejects_unbounded_cpu_local_extent(self):
        for size in (0, MAX_CPU_LOCAL_BYTES + 1):
            with self.subTest(size=size), self.assertRaisesRegex(Reject, "cpu-local-size"):
                validate_root(Request(), replace(Context(), cpu_local_size=size))

    def test_rejects_stack_cpu_local_overlap(self):
        request = replace(Request(), cpu_local=Request().stack_top - 128)
        with self.assertRaisesRegex(Reject, "extent-overlap"):
            validate_root(request, Context())

    def test_rejects_allocator_owner_snapshot_that_is_stale_or_invalid(self):
        for context in (
            replace(Context(), allocator_valid=False),
            replace(Context(), owner_ledger_valid=False),
            replace(Context(), allocator_generation=20),
            replace(Context(), expected_allocator_generation=0),
        ):
            with self.subTest(context=context), self.assertRaisesRegex(Reject, "allocator"):
                validate_root(Request(), context)

    def test_rejects_virtual_extent_overflow_and_noncanonical_boundary(self):
        with self.assertRaisesRegex(Reject, "cpu-local-overflow"):
            validate_root(replace(Request(), cpu_local=0xFFFFFFFFFFFFFFF0), replace(Context(), cpu_local_size=64))
        request = replace(Request(), stack_top=0xFFFF800000000000)
        with self.assertRaisesRegex(Reject, "extent-canonical"):
            validate_root(request, Context())


class SourceContractTests(unittest.TestCase):
    def test_validation_context_abi_has_fixed_size_and_generation_binding(self):
        self.assertIn("struc AP_TRAMPOLINE_VALIDATE_CONTEXT", ABI)
        self.assertIn("AP_TRAMPOLINE_VALIDATE_CONTEXT_size != 128", ABI)
        self.assertIn(".entry_code_base", ABI)
        self.assertIn(".entry_code_size", ABI)
        self.assertIn("AP_TRAMPOLINE_LOCAL_CACHE_CONTEXT_size != 56", ABI)
        self.assertIn(".expected_root_generation", ABI)
        self.assertIn(".cache_policy_info", ABI)
        self.assertIn(".expected_allocator_generation", ABI)
        self.assertIn(".stack_size", ABI)
        self.assertIn(".cpu_local_size", ABI)

    def test_concrete_callbacks_are_exported_and_used_as_walk_policies(self):
        self.assertIn("GLOBAL ap_trampoline_validate_page", VALIDATOR)
        self.assertIn("GLOBAL ap_trampoline_validate_root", VALIDATOR)
        self.assertIn("GLOBAL ap_trampoline_validate_local_cache", VALIDATOR)
        self.assertIn("call cpu_detect", VALIDATOR)
        self.assertIn("call paging_capture_context", VALIDATOR)
        self.assertIn("call cache_policy_capture", VALIDATOR)
        self.assertIn("AP_TRAMPOLINE_LOCAL_CACHE_CONTEXT", VALIDATOR)
        self.assertIn("cmp ecx, 19", VALIDATOR)
        self.assertIn("PAGING_INFO.root_physical", VALIDATOR)
        self.assertIn("PAGE_OWNER_KERNEL", VALIDATOR)
        self.assertIn("call paging_walk_virtual", VALIDATOR)
        self.assertIn("MEMORY_RESERVATION_AP_TRAMPOLINE", VALIDATOR)
        self.assertIn("EFI_LOADER_DATA", VALIDATOR)
        self.assertIn("BI_AP_TRAMPOLINE_BASE", VALIDATOR)
        self.assertIn("PAGING_RESULT_NO_EXECUTE", VALIDATOR)
        self.assertIn("call page_access_owner_contains", VALIDATOR)
        self.assertIn("PAGE_OWNER_AP_STACK", VALIDATOR)
        self.assertIn("PAGE_OWNER_AP_CPU_LOCAL", VALIDATOR)
        self.assertIn("add r13, PAGE_ALLOCATOR_PAGE_SIZE", VALIDATOR)

    def test_local_cache_validator_imports_cpu_info_abi(self):
        self.assertIn('%include "include/cpu_info.inc"', VALIDATOR)
        self.assertIn("CPU_INFO_size", VALIDATOR)
        self.assertIn("CPU_INFO.features", VALIDATOR)

    def test_code_extent_checks_final_byte_after_recomputing_end(self):
        self.assertIn(
            "mov rax, [r12 + AP_TRAMPOLINE_VALIDATE_CONTEXT.entry_code_base]\n"
            "    mov rdx, [r12 + AP_TRAMPOLINE_VALIDATE_CONTEXT.entry_code_size]\n"
            "    add rax, rdx\n    jc .root_bad\n    lea rdi, [rax - 1]",
            VALIDATOR,
        )

    def test_ap_local_cache_gate_checks_bsp_lock_owner_before_and_after(self):
        local = VALIDATOR[VALIDATOR.index("ap_trampoline_validate_local_cache:"):]
        self.assertGreaterEqual(local.count("call paging_global_lock_is_held_by"), 2)
        self.assertIn("APIC_INFO.bsp_apic_id", local)
        self.assertIn("APIC_INFO_size", local)
        self.assertIn("paging_global_lock_is_held_by", (ROOT / "kernel/mm/paging_smp.asm").read_text())

    def test_ap_local_cache_gate_aligns_and_bounds_all_source_arrays(self):
        local = VALIDATOR[VALIDATOR.index("ap_trampoline_validate_local_cache:"):]
        for field in (
            "MEMORY_MAP_INFO.ranges_pointer",
            "MEMORY_MAP_INFO.reservations_pointer",
            "PAGE_ALLOCATOR_INFO.free_ranges_pointer",
            "PAGE_ALLOCATOR_INFO.owners_pointer",
            "CACHE_POLICY_INFO.ranges_pointer",
        ):
            marker = f"mov r10, [r10 + {field}]"
            self.assertIn(marker, local)
            tail = local.split(marker, 1)[1]
            self.assertIn("test r10, 7\n    jnz .local_bad", tail.split("AP_LOCAL_ADD_REGION", 1)[0])
        self.assertGreaterEqual(local.count("cmp ecx, 1\n    jb .local_bad"), 5)

    def test_walkers_copy_paging_snapshot_before_walk(self):
        self.assertIn("rep movsq", VALIDATOR)
        self.assertIn("mov rdi, rsp", VALIDATOR)
        self.assertIn("call paging_walk_virtual", VALIDATOR)

    def test_large_page_pat_bit_is_not_mistaken_for_huge_page_marker(self):
        self.assertIn("cmp qword [rsp + PAGING_RESULT.page_size], 4096", VALIDATOR)
        self.assertIn("(1 << 7)", VALIDATOR)
        self.assertIn("(1 << 12)", VALIDATOR)
        self.assertIn("call cache_policy_range_is_wb", VALIDATOR)
        self.assertIn("PAGING_INFO.cr4", VALIDATOR)
        self.assertIn("PAGING_INFO.efer", VALIDATOR)
        self.assertIn("PAGING_INFO.cr0", VALIDATOR)
        self.assertIn("EFI_MEMORY_XP", VALIDATOR)
        self.assertIn(".cache_policy_info", VALIDATOR)
        self.assertIn("PAGE_OWNER_AP_STACK", (ROOT / "include/page_allocator.inc").read_text())
        self.assertIn("GLOBAL page_access_owner_contains", (ROOT / "kernel/mm/page_access.asm").read_text())

    def test_validator_object_is_built_and_linked_twice(self):
        self.assertIn('"$ROOT/kernel/cpu/ap_trampoline_validate.asm"', BUILD)
        self.assertIn('"$BUILD/obj/kernel-ap-trampoline-validate.o"', BUILD)
        self.assertEqual(BUILD.count('"$BUILD/obj/kernel-ap-trampoline-validate.o"'), 3)  # output plus two kernel links

    def test_ap_entry_requires_local_cache_qualification_before_arrival(self):
        entry = ENTRY[ENTRY.index("ap_entry:"):ENTRY.index("ap_entry_end:")]
        self.assertIn("call ap_trampoline_validate_local_cache", entry)
        self.assertIn("AP_TRAMPOLINE_CPU_LOCAL_CACHE_READY", entry)
        self.assertIn("AP_TRAMPOLINE_CPU_LOCAL_CACHE_FAILED", entry)
        self.assertLess(entry.index("call arch_init_ap_descriptors"),
                        entry.index("call ap_trampoline_validate_local_cache"))
        self.assertLess(entry.index("call ap_trampoline_validate_local_cache"),
                        entry.index("AP_TRAMPOLINE_CPU_LOCAL_STATE_ARRIVED"))
        self.assertIn("ap_startup_local_cache_context", ENTRY)
        self.assertIn("CACHE_POLICY_MAX_VARIABLE_MTRRS", ENTRY)
        self.assertIn("AP_TRAMPOLINE_LOCAL_CACHE_CONTEXT_VALID", ENTRY)
        self.assertIn("ap_startup_mtrr_raw", ENTRY)
        startup = ENTRY[ENTRY.index(".ap_trampoline_sipi_lock_ready:"):
                        ENTRY.index(".ap_trampoline_sipi_lock_release_failed:")]
        self.assertLess(startup.index("ap_trampoline_capture_mtrr_pair"),
                        startup.index("call apic_send_startup_sequence"))

    def test_ap_installs_bsp_pat_and_mtrrs_before_local_capture(self):
        local = VALIDATOR[VALIDATOR.index("ap_trampoline_validate_local_cache:"):]
        for token in ("CACHE_POLICY_INFO.mtrr_cap", "CACHE_POLICY_INFO.fixed_mtrrs",
                      "ap_startup_mtrr_raw", "wrmsr", "wbinvd",
                      "CACHE_POLICY_INFO.pat_msr", "CACHE_POLICY_INFO.mtrr_def_type",
                      "and rax, ~((1 << 30) | (1 << 29))",
                      "call cache_policy_capture"):
            self.assertIn(token, local)
        self.assertLess(local.index("wrmsr"), local.index("call cache_policy_capture"))
        self.assertLess(local.index("and rax, ~((1 << 30) | (1 << 29))"),
                        local.index("call cache_policy_capture"))
        self.assertIn("repe cmpsq", local)
        self.assertIn("repe cmpsb", local)
        self.assertIn("CACHE_POLICY_MAX_VARIABLE_MTRRS * 16", local)

    def test_bsp_holds_mutation_lock_until_ap_local_cache_gate_completes(self):
        sipi = ENTRY[ENTRY.index(".ap_trampoline_sipi_lock_ready:"):
                     ENTRY.index(".ap_trampoline_sipi_lock_release_failed:")]
        self.assertIn("call apic_send_startup_sequence", sipi)
        self.assertIn("call paging_global_lock_release", sipi)
        self.assertLess(sipi.index("call apic_send_startup_sequence"),
                        sipi.index("AP_TRAMPOLINE_CPU_LOCAL_STATE_ARRIVED"))
        self.assertLess(sipi.index("AP_TRAMPOLINE_CPU_LOCAL_STATE_ARRIVED"),
                        sipi.index("call paging_global_lock_release"))
        self.assertIn("AP_TRAMPOLINE_CPU_LOCAL_CACHE_FAILED", sipi)
        self.assertIn("AP_TRAMPOLINE_CPU_LOCAL_CACHE_READY", sipi)

    def test_test_suite_is_integrated_in_memory_group(self):
        self.assertIn("python3 tools/test_ap_trampoline_validation.py", MAKE)


if __name__ == "__main__":
    unittest.main(verbosity=2)
