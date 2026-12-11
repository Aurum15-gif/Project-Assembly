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
class Request:
    image_physical: int = PAGE_BASE
    root_physical: int = ROOT_PHYSICAL
    root_generation: int = 7
    virtual_bits: int = 48
    stack_top: int = 0xFFFF800000010000
    entry: int = 0xFFFF800000020000
    cpu_local: int = 0xFFFF800000030000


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
        Reservation(RES_KERNEL, 0x200000, 0x400000),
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
    target_virtual_bits: int = 48
    target_levels: int = 4
    la57: bool = False
    expected_root_generation: int = 7
    resolver_available: bool = True
    walks: tuple[tuple[int, Walk], ...] = (
        (PAGE_BASE, Walk(PAGE_BASE, PAGE_SIZE, PRESENT | WRITABLE)),
        (0xFFFF800000020000, Walk(0x400000, PAGE_SIZE, PRESENT)),
        (0xFFFF80000000FFFF, Walk(0x500FFF, PAGE_SIZE, PRESENT | WRITABLE | NX)),
        (0xFFFF800000030000, Walk(0x600000, PAGE_SIZE, PRESENT | WRITABLE | NX)),
    )


def _fail(condition: bool, reason: str) -> None:
    if not condition:
        raise Reject(reason)


def _walk_map(context: Context) -> dict[int, Walk]:
    return dict(context.walks)


def _walk(context: Context, address: int) -> Walk:
    _fail(context.resolver_available, "resolver")
    result = _walk_map(context).get(address)
    _fail(result is not None, "not-present")
    assert result is not None
    return result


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
            _fail(descriptor.kind == EFI_LOADER_DATA, "descriptor-type")
            _fail((descriptor.attributes & 0x1F) == EFI_MEMORY_WB, "descriptor-cache")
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
    """Model the concrete validate_root callback, including all handoff pages."""
    validate_page(request, context)
    entry = _walk(context, request.entry)
    _fail((entry.flags & (PRESENT | USER | NX)) == PRESENT, "entry-permissions")
    _fail(entry.pat_index == 0, "entry-cache")
    _fail(entry.effective_wb, "entry-effective-cache")
    stack = _walk(context, request.stack_top - 1)
    _fail((stack.flags & (PRESENT | WRITABLE | USER | NX)) == (PRESENT | WRITABLE | NX), "stack-permissions")
    _fail(stack.pat_index == 0, "stack-cache")
    _fail(stack.effective_wb, "stack-effective-cache")
    cpu_local = _walk(context, request.cpu_local)
    _fail((cpu_local.flags & (PRESENT | WRITABLE | USER | NX)) == (PRESENT | WRITABLE | NX), "cpu-local-permissions")
    _fail(cpu_local.pat_index == 0, "cpu-local-cache")
    _fail(cpu_local.effective_wb, "cpu-local-effective-cache")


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
        for address, reason in ((Request().entry, "entry-effective-cache"), (Request().stack_top - 1, "stack-effective-cache"), (Request().cpu_local, "cpu-local-effective-cache")):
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
        rows[Request().stack_top - 1] = Walk(0x500FFF, 2 * 1024 * 1024, PRESENT | WRITABLE | NX)
        rows[Request().cpu_local] = Walk(0x600000, 2 * 1024 * 1024, PRESENT | WRITABLE | NX)
        validate_root(Request(), replace(Context(), walks=tuple(rows.items())))

    def test_entry_must_be_executable_supervisor_wb(self):
        for flags in (PRESENT | NX, PRESENT | USER, WRITABLE):
            rows = dict(Context().walks)
            rows[Request().entry] = Walk(0x400000, PAGE_SIZE, flags)
            with self.subTest(flags=flags):
                with self.assertRaises(Reject):
                    validate_root(Request(), replace(Context(), walks=tuple(rows.items())))

    def test_stack_must_be_writable_supervisor_nx_wb(self):
        address = Request().stack_top - 1
        for flags in (PRESENT, PRESENT | WRITABLE, PRESENT | WRITABLE | USER | NX):
            rows = dict(Context().walks)
            rows[address] = Walk(0x500FFF, PAGE_SIZE, flags)
            with self.subTest(flags=flags):
                with self.assertRaises(Reject):
                    validate_root(Request(), replace(Context(), walks=tuple(rows.items())))

    def test_cpu_local_must_be_writable_supervisor_nx_wb(self):
        address = Request().cpu_local
        rows = dict(Context().walks)
        rows[address] = Walk(0x600000, PAGE_SIZE, PRESENT | WRITABLE)
        with self.assertRaisesRegex(Reject, "cpu-local-permissions"):
            validate_root(Request(), replace(Context(), walks=tuple(rows.items())))


class SourceContractTests(unittest.TestCase):
    def test_validation_context_abi_has_fixed_size_and_generation_binding(self):
        self.assertIn("struc AP_TRAMPOLINE_VALIDATE_CONTEXT", ABI)
        self.assertIn("AP_TRAMPOLINE_VALIDATE_CONTEXT_size != 64", ABI)
        self.assertIn(".expected_root_generation", ABI)
        self.assertIn(".cache_policy_info", ABI)

    def test_concrete_callbacks_are_exported_and_used_as_walk_policies(self):
        self.assertIn("GLOBAL ap_trampoline_validate_page", VALIDATOR)
        self.assertIn("GLOBAL ap_trampoline_validate_root", VALIDATOR)
        self.assertIn("call paging_walk_virtual", VALIDATOR)
        self.assertIn("MEMORY_RESERVATION_AP_TRAMPOLINE", VALIDATOR)
        self.assertIn("EFI_LOADER_DATA", VALIDATOR)
        self.assertIn("BI_AP_TRAMPOLINE_BASE", VALIDATOR)
        self.assertIn("PAGING_RESULT_NO_EXECUTE", VALIDATOR)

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

    def test_validator_object_is_built_and_linked_twice(self):
        self.assertIn('"$ROOT/kernel/cpu/ap_trampoline_validate.asm"', BUILD)
        self.assertIn('"$BUILD/obj/kernel-ap-trampoline-validate.o"', BUILD)
        self.assertEqual(BUILD.count('"$BUILD/obj/kernel-ap-trampoline-validate.o"'), 3)  # output plus two kernel links

    def test_test_suite_is_integrated_in_memory_group(self):
        self.assertIn("python3 tools/test_ap_trampoline_validation.py", MAKE)


if __name__ == "__main__":
    unittest.main(verbosity=2)
