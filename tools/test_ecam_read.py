#!/usr/bin/env python3
"""Reference and source-contract tests for the verified PCIe ECAM dword reader."""
from __future__ import annotations

from dataclasses import dataclass
import re
import unittest
from pathlib import Path

from test_ecam_address import calculate_address
from test_mcfg import Allocation, FLAG_HAS_ALLOCATIONS, FLAG_TABLE_VALID, Inventory

ROOT = Path(__file__).resolve().parents[1]
SOURCE = (ROOT / "kernel/bus/pcie_ecam_read.asm").read_text(encoding="utf-8")
ABI = (ROOT / "include/pcie_ecam_auth.inc").read_text(encoding="utf-8")
BUILD = (ROOT / "build.sh").read_text(encoding="utf-8")
ENTRY = (ROOT / "kernel/entry.asm").read_text(encoding="utf-8")
MAKEFILE = (ROOT / "Makefile").read_text(encoding="utf-8")

OK = 0
INVALID = 1
BUSY = 2
PAGING = 3
APERTURE = 4
HANDLE = 5
MAPPING = 6
CACHE = 7
LEAF = 8
NOT_PRESENT = 9
ECAM_KIND = 1
PAGE_4K = 4096
PAGE_2M = 2 * 1024 * 1024


@dataclass(frozen=True)
class Claim:
    base: int
    length: int
    owner: int = 7
    generation: int = 3
    kind: int = ECAM_KIND
    active: bool = True


@dataclass(frozen=True)
class Mapping:
    physical_base: int
    virtual_base: int = 0xFFFF800000000000
    page_size: int = PAGE_4K
    translation_bias: int = 0
    present: bool = True
    writable: bool = True
    user: bool = False
    nx: bool = True
    pwt: bool = True
    pcd: bool = True
    pat: bool = False
    uc: bool = True


def read_preflight(
    inventory: Inventory,
    *,
    segment: int,
    bus: int,
    device: int,
    function: int,
    register_offset: int,
    allocation_index: int,
    claim: Claim | None,
    mapping: Mapping | None,
    lock_held: bool = True,
    interrupts_disabled: bool = True,
    aperture_uc: bool = True,
    registry_entries_pointer: int = 0x300000,
    registry_capacity: int = 8,
    resolver_cookie_pointer: int = 0x800000,
) -> tuple[int, int | None]:
    """Model the fail-closed checks before the assembly routine's sole load."""
    if not lock_held or not interrupts_disabled:
        return BUSY, None
    if not (0 <= segment <= 0xFFFF and 0 <= bus <= 0xFF):
        return INVALID, None
    if not (0 <= device <= 31 and 0 <= function <= 7):
        return INVALID, None
    if not (0 <= register_offset <= 4092 and register_offset % 4 == 0):
        return INVALID, None

    # Opaque resolver state must not point into the stack frame overwritten by
    # the paging snapshot and translation result.
    if 0x700000 <= resolver_cookie_pointer < 0x7000D8:
        return INVALID, None

    # The registry entry ledger is untrusted caller storage until its full
    # extent and separation from every fixed read-context record are proven.
    if registry_entries_pointer <= 0 or registry_entries_pointer % 8:
        return INVALID, None
    if not 1 <= registry_capacity <= 64:
        return INVALID, None
    entries_end = registry_entries_pointer + registry_capacity * 48
    if entries_end > (1 << 64) - 1:
        return INVALID, None
    fixed_records = (
        (0x2A0000, 0x2A0050),  # PCIE_ECAM_READ_CONTEXT
        (0x2B0000, 0x2B0210),  # MCFG_INFO
        (0x2C0000, 0x2C0040),  # CPU_INFO (64 bytes)
        (0x2D0000, 0x2D0098),  # CACHE_POLICY_INFO (152 bytes)
        (0x280000, 0x280028),  # MMIO_REGISTRY_INFO
        (0x290000, 0x290018),  # MMIO_REGISTRY_HANDLE
        (0x700000, 0x7000D8),  # pcie_ecam_read32 writable stack frame
    )
    if any(registry_entries_pointer < end and start < entries_end
           for start, end in fixed_records):
        return INVALID, None

    allocations = inventory.allocations or []
    if not (0 <= allocation_index < len(allocations)):
        return INVALID, None
    allocation = allocations[allocation_index]
    if allocation.segment != segment or not allocation.start_bus <= bus <= allocation.end_bus:
        return INVALID, None
    address = calculate_address(inventory, segment, bus, device, function, register_offset)
    if address is None:
        return INVALID, None
    aperture_length = (allocation.end_bus - allocation.start_bus + 1) << 20
    aperture_end = allocation.base + aperture_length
    if not aperture_uc or aperture_end <= allocation.base:
        return APERTURE, None

    if (claim is None or not claim.active or claim.kind != ECAM_KIND
            or claim.owner == 0 or claim.generation == 0
            or claim.base != allocation.base or claim.length != aperture_length):
        return HANDLE, None

    if mapping is None:
        return MAPPING, None
    if mapping.page_size not in (PAGE_4K, PAGE_2M):
        return LEAF, None

    offset = address - allocation.base
    virtual_address = mapping.virtual_base + offset
    translated = mapping.physical_base + (virtual_address - mapping.virtual_base) + mapping.translation_bias
    if translated != address or not allocation.base <= address < aperture_end:
        return MAPPING, None

    leaf_base = translated & ~(mapping.page_size - 1)
    leaf_end = leaf_base + mapping.page_size
    if leaf_base < claim.base or leaf_end > claim.base + claim.length:
        return HANDLE, None

    if not mapping.present or not mapping.writable or mapping.user or not mapping.nx:
        return MAPPING, None
    if not mapping.pwt or not mapping.pcd or mapping.pat or not mapping.uc:
        return CACHE, None
    return OK, address



def read_function_header(
    inventory: Inventory, *, segment: int, bus: int, device: int, function: int,
    claim: Claim | None, mapping: Mapping | None,
    config_dwords: tuple[int, int, int], lock_held: bool = True,
    interrupts_disabled: bool = True, wrapper_stack_alias: bool = False,
) -> tuple[int, tuple[int, int, int] | None]:
    """Model the three-read presence/class/header probe used by enumeration."""
    if wrapper_stack_alias:
        return INVALID, None
    for offset in (0x00, 0x08, 0x0C):
        status, _ = read_preflight(
            inventory, segment=segment, bus=bus, device=device, function=function,
            register_offset=offset, allocation_index=0, claim=claim, mapping=mapping,
            lock_held=lock_held, interrupts_disabled=interrupts_disabled,
        )
        if status != OK:
            return status, None
    if config_dwords[0] & 0xFFFF == 0xFFFF:
        return NOT_PRESENT, None
    return OK, config_dwords




def scan_device_functions(
    inventory: Inventory, *, segment: int, bus: int, device: int,
    claim: Claim | None, mapping: Mapping | None,
    function0: tuple[int, int, int] | None,
    additional_vendor_ids: dict[int, int] | None = None,
    lock_held: bool = True, interrupts_disabled: bool = True,
) -> tuple[int, int]:
    """Model one-device function-presence scan; returns status and 8-bit mask."""
    if function0 is None:
        function0 = (0xFFFFFFFF, 0, 0)
    status, header = read_function_header(
        inventory, segment=segment, bus=bus, device=device, function=0,
        claim=claim, mapping=mapping, config_dwords=function0,
        lock_held=lock_held, interrupts_disabled=interrupts_disabled,
    )
    if status == NOT_PRESENT:
        return OK, 0
    if status != OK or header is None:
        return status, 0
    mask = 1
    header_type = (header[2] >> 16) & 0xFF
    if not (header_type & 0x80):
        return OK, mask
    for function in range(1, 8):
        status, _ = read_preflight(
            inventory, segment=segment, bus=bus, device=device, function=function,
            register_offset=0, allocation_index=0, claim=claim, mapping=mapping,
            lock_held=lock_held, interrupts_disabled=interrupts_disabled,
        )
        if status != OK:
            return status, 0
        vendor_device = (additional_vendor_ids or {}).get(function, 0xFFFFFFFF)
        if vendor_device & 0xFFFF != 0xFFFF:
            mask |= 1 << function
    return OK, mask


class EcamReadReferenceTests(unittest.TestCase):
    def setUp(self) -> None:
        self.inventory = Inventory(
            flags=FLAG_TABLE_VALID | FLAG_HAS_ALLOCATIONS,
            allocations=[Allocation(0xE0000000, 0, 0, 3)],
            source_count=1,
        )
        self.claim = Claim(0xE0000000, 4 * (1 << 20))
        self.mapping = Mapping(0xE0000000)

    def call(self, **overrides: object) -> tuple[int, int | None]:
        args: dict[str, object] = {
            "inventory": self.inventory,
            "segment": 0,
            "bus": 1,
            "device": 2,
            "function": 3,
            "register_offset": 0x40,
            "allocation_index": 0,
            "claim": self.claim,
            "mapping": self.mapping,
        }
        args.update(overrides)
        inventory = args.pop("inventory")
        return read_preflight(inventory, **args)  # type: ignore[arg-type]

    def test_device_scan_uses_multifunction_bit_and_returns_presence_mask(self) -> None:
        multifunction = (0x12348086, 0x06010002, 0x00800000)
        status, mask = scan_device_functions(
            self.inventory, segment=0, bus=1, device=2, claim=self.claim,
            mapping=self.mapping, function0=multifunction,
            additional_vendor_ids={1: 0x11111234, 3: 0x33335678, 7: 0x777790AB},
        )
        self.assertEqual((status, mask), (OK, 0x8B))

    def test_device_scan_skips_extra_functions_for_single_function_header(self) -> None:
        single = (0x12348086, 0x06010002, 0x00000000)
        status, mask = scan_device_functions(
            self.inventory, segment=0, bus=1, device=2, claim=self.claim,
            mapping=self.mapping, function0=single,
            additional_vendor_ids={1: 0x11111234, 2: 0x22225678},
        )
        self.assertEqual((status, mask), (OK, 1))

    def test_device_scan_absent_function_zero_and_read_errors_are_atomic(self) -> None:
        status, mask = scan_device_functions(
            self.inventory, segment=0, bus=1, device=2, claim=self.claim,
            mapping=self.mapping, function0=None,
        )
        self.assertEqual((status, mask), (OK, 0))
        status, mask = scan_device_functions(
            self.inventory, segment=0, bus=1, device=2, claim=self.claim,
            mapping=self.mapping, function0=(0x12348086, 0, 0x00800000),
            additional_vendor_ids={1: 0x11111234}, lock_held=False,
        )
        self.assertEqual((status, mask), (BUSY, 0))

    def test_function_header_probe_returns_three_standard_dwords(self) -> None:
        config = (0x12348086, 0x06010002, 0x00008000)
        status, values = read_function_header(
            self.inventory, segment=0, bus=1, device=2, function=3,
            claim=self.claim, mapping=self.mapping, config_dwords=config,
        )
        self.assertEqual(status, OK)
        self.assertEqual(values, config)

    def test_function_header_probe_rejects_inputs_aliasing_its_save_area(self) -> None:
        status, values = read_function_header(
            self.inventory, segment=0, bus=1, device=2, function=3,
            claim=self.claim, mapping=self.mapping, config_dwords=(0x12348086, 0, 0),
            wrapper_stack_alias=True,
        )
        self.assertEqual((status, values), (INVALID, None))

    def test_function_header_probe_stops_on_absent_function_or_read_error(self) -> None:
        absent = (0xFFFFFFFF, 0, 0)
        status, values = read_function_header(
            self.inventory, segment=0, bus=1, device=2, function=3,
            claim=self.claim, mapping=self.mapping, config_dwords=absent,
        )
        self.assertEqual((status, values), (NOT_PRESENT, None))
        status, values = read_function_header(
            self.inventory, segment=0, bus=1, device=2, function=3,
            claim=self.claim, mapping=self.mapping, config_dwords=(0x12348086, 0, 0),
            lock_held=False,
        )
        self.assertEqual((status, values), (BUSY, None))

    def test_valid_4k_leaf_passes(self) -> None:
        status, physical = self.call()
        self.assertEqual(status, OK)
        self.assertEqual(physical, 0xE0000000 + (1 << 20) + (2 << 15) + (3 << 12) + 0x40)

    def test_valid_2m_leaf_passes_when_entire_leaf_is_claimed(self) -> None:
        mapping = Mapping(0xE0000000, page_size=PAGE_2M)
        status, _ = self.call(mapping=mapping)
        self.assertEqual(status, OK)

    def test_no_outer_lock_or_interrupts_enabled_is_refused(self) -> None:
        self.assertEqual(self.call(lock_held=False)[0], BUSY)
        self.assertEqual(self.call(interrupts_disabled=False)[0], BUSY)

    def test_malformed_bdf_or_register_offset_is_refused(self) -> None:
        for args in (
            {"device": 32}, {"function": 8}, {"register_offset": 4096},
            {"register_offset": 0x42}, {"bus": 4}, {"allocation_index": 1},
        ):
            with self.subTest(args=args):
                self.assertEqual(self.call(**args)[0], INVALID)

    def test_registry_entry_array_must_be_disjoint_from_fixed_records(self) -> None:
        for pointer in (0x2A0000, 0x2B0000, 0x2B0208, 0x2C0000, 0x2D0000, 0x280000, 0x290000):
            with self.subTest(pointer=hex(pointer)):
                self.assertEqual(self.call(registry_entries_pointer=pointer)[0], INVALID)
        self.assertEqual(self.call(registry_entries_pointer=0x2A0050 - 8)[0], INVALID)
        self.assertEqual(self.call(registry_entries_pointer=0x2D0098)[0], OK)
        self.assertEqual(self.call(registry_entries_pointer=0x7000D8)[0], OK)
        self.assertEqual(self.call(registry_entries_pointer=0x7000D0)[0], INVALID)
        self.assertEqual(self.call(resolver_cookie_pointer=0x700000)[0], INVALID)
        self.assertEqual(self.call(resolver_cookie_pointer=0x7000D7)[0], INVALID)
        self.assertEqual(self.call(resolver_cookie_pointer=0x7000D8)[0], OK)

    def test_bdf_inputs_survive_validation_until_scratch_copy(self) -> None:
        self.assertIn("mov edi, edx                    ; preserve bus while validation macros use RDX", SOURCE)
        self.assertIn("mov [rsp + 200], edi            ; bus", SOURCE)
        self.assertIn("mov edx, [r15 + MMIO_REGISTRY_INFO.capacity]", SOURCE)

    def test_caller_records_are_separated_from_the_writable_stack_frame_before_stores(self) -> None:
        context_guard = SOURCE.index("ECAM_READ_DISJOINT rbx, PCIE_ECAM_READ_CONTEXT_size, rsp, 216")
        first_stack_store = SOURCE.index("mov [rsp + 196], esi")
        self.assertLess(context_guard, first_stack_store)
        for token in (
            "ECAM_READ_DISJOINT r12, MCFG_INFO_size, rsp, 216",
            "ECAM_READ_DISJOINT r13, CPU_INFO_size, rsp, 216",
            "ECAM_READ_DISJOINT r14, CACHE_POLICY_INFO_size, rsp, 216",
            "ECAM_READ_DISJOINT r15, MMIO_REGISTRY_INFO_size, rsp, 216",
            "ECAM_READ_DISJOINT rbp, MMIO_REGISTRY_HANDLE_size, rsp, 216",
            "ECAM_READ_ARRAY_DISJOINT r10, r11, rsp, 216",
            ".resolver_cookie_stack_disjoint:",
        ):
            self.assertIn(token, SOURCE)

    def test_registry_entry_storage_is_checked_before_mapping_authorization(self) -> None:
        capacity = SOURCE.index("mov edx, [r15 + MMIO_REGISTRY_INFO.capacity]")
        pointer = SOURCE.index("mov r10, [r15 + MMIO_REGISTRY_INFO.entries_pointer]")
        extent = SOURCE.index("imul r11, MMIO_REGISTRY_ENTRY_size")
        separation = SOURCE.index("ECAM_READ_ARRAY_DISJOINT r10, r11, r12, MCFG_INFO_size")
        authorization = SOURCE.index("call mmio_registry_authorize_mapping")
        self.assertLess(capacity, pointer)
        self.assertLess(pointer, extent)
        self.assertLess(extent, separation)
        self.assertLess(separation, authorization)
        for token in (
            "ECAM_READ_ARRAY_DISJOINT r10, r11, rbx, PCIE_ECAM_READ_CONTEXT_size",
            "ECAM_READ_ARRAY_DISJOINT r10, r11, r13, CPU_INFO_size",
            "ECAM_READ_ARRAY_DISJOINT r10, r11, r14, CACHE_POLICY_INFO_size",
            "ECAM_READ_ARRAY_DISJOINT r10, r11, r15, MMIO_REGISTRY_INFO_size",
            "ECAM_READ_ARRAY_DISJOINT r10, r11, rbp, MMIO_REGISTRY_HANDLE_size",
        ):
            self.assertIn(token, SOURCE)

    def test_registry_entry_array_extent_and_capacity_are_bounded(self) -> None:
        self.assertEqual(self.call(registry_capacity=65)[0], INVALID)
        self.assertEqual(self.call(registry_entries_pointer=(1 << 64) - 200)[0], INVALID)
        self.assertEqual(self.call(registry_entries_pointer=0x300001)[0], INVALID)

    def test_handle_must_be_active_exact_ecam_claim(self) -> None:
        for claim in (
            None,
            Claim(0xE0000000, 4 * (1 << 20), active=False),
            Claim(0xE0000000, 4 * (1 << 20), generation=0),
            Claim(0xE0000000, 4 * (1 << 20), owner=0),
            Claim(0xE0000000, 4 * (1 << 20), kind=2),
            Claim(0xE0000000, 1 << 20),
            Claim(0xE0100000, 4 * (1 << 20)),
        ):
            with self.subTest(claim=claim):
                self.assertEqual(self.call(claim=claim)[0], HANDLE)

    def test_mapping_must_translate_exact_requested_ecam_address(self) -> None:
        wrong = Mapping(0xE0000000, translation_bias=PAGE_4K)
        self.assertEqual(self.call(mapping=wrong)[0], MAPPING)

    def test_complete_large_leaf_must_be_inside_claim(self) -> None:
        one_bus = Inventory(
            flags=FLAG_TABLE_VALID | FLAG_HAS_ALLOCATIONS,
            allocations=[Allocation(0xE0000000, 0, 0, 0)],
            source_count=1,
        )
        claim = Claim(0xE0000000, 1 << 20)
        mapping = Mapping(0xE0000000, page_size=PAGE_2M)
        status, _ = read_preflight(
            one_bus, segment=0, bus=0, device=0, function=0,
            register_offset=0, allocation_index=0, claim=claim, mapping=mapping,
        )
        self.assertEqual(status, HANDLE)

    def test_user_or_nonwritable_or_executable_translation_is_refused(self) -> None:
        for mapping in (
            Mapping(0xE0000000, user=True),
            Mapping(0xE0000000, writable=False),
            Mapping(0xE0000000, nx=False),
            Mapping(0xE0000000, present=False),
        ):
            with self.subTest(mapping=mapping):
                self.assertEqual(self.call(mapping=mapping)[0], MAPPING)

    def test_pat3_uc_is_required(self) -> None:
        for mapping in (
            Mapping(0xE0000000, pwt=False),
            Mapping(0xE0000000, pcd=False),
            Mapping(0xE0000000, pat=True),
            Mapping(0xE0000000, uc=False),
        ):
            with self.subTest(mapping=mapping):
                self.assertEqual(self.call(mapping=mapping)[0], CACHE)
        self.assertEqual(self.call(aperture_uc=False)[0], APERTURE)

    def test_1g_leaf_is_not_accepted_for_an_mcfg_window(self) -> None:
        self.assertEqual(self.call(mapping=Mapping(0xE0000000, page_size=1 << 30))[0], LEAF)


class EcamReadAssemblyContractTests(unittest.TestCase):
    def test_read_context_and_backend_are_built_and_linked(self) -> None:
        self.assertIn("PCIE_ECAM_READ_CONTEXT_size != 80", ABI)
        self.assertIn('"$ROOT/kernel/bus/pcie_ecam_read.asm"', BUILD)
        self.assertEqual(BUILD.count('"$BUILD/obj/kernel-pcie-ecam-read.o"'), 3)
        self.assertIn("tools/test_ecam_read.py", MAKEFILE)

    def test_checks_precede_the_only_volatile_dword_load(self) -> None:
        code = "\n".join(line.split(";", 1)[0] for line in SOURCE.splitlines())
        ordered = (
            "call paging_global_lock_is_owned",
            "call paging_capture_context",
            "call pcie_ecam_validate_uc_aperture",
            "call pcie_ecam_calculate_address",
            "call mmio_registry_authorize_mapping",
            "call paging_walk_virtual",
            "call cache_policy_range_is_uc",
            "mov edx, [rax]",
        )
        positions = [code.index(token) for token in ordered]
        self.assertEqual(positions, sorted(positions))
        self.assertEqual(code.count("mov edx, [rax]"), 1)

    def test_function_probe_validates_all_caller_storage_before_pushes(self) -> None:
        helper = SOURCE[SOURCE.index("pcie_ecam_read_function_header:"):]
        prepush = helper.index("ECAM_FUNCTION_PREPUSH_RECORD PCIE_ECAM_READ_CONTEXT.mcfg_info")
        pushes = helper.index("push rbx")
        self.assertLess(prepush, pushes)
        for token in (
            "lea r10, [rsp - 40]",
            "mov rax, [rdi + PCIE_ECAM_READ_CONTEXT.resolver_cookie]",
            "mov r11, [rax + MMIO_REGISTRY_INFO.entries_pointer]",
            "cmp r11, rsp",
            ".function_pre_invalid:",
        ):
            self.assertIn(token, helper)

    def test_device_scan_uses_header_multifunction_bit_and_vendor_presence(self) -> None:
        helper = SOURCE[SOURCE.index("pcie_ecam_scan_device_functions:"):]
        self.assertEqual(helper.count("call pcie_ecam_read_function_header"), 1)
        self.assertEqual(helper.count("call pcie_ecam_read32"), 1)
        for token in ("test r15d, 0x00800000", "bts r14d, r13d", "cmp r13d, 8", "PCIE_ECAM_READ_STATUS_NOT_PRESENT"):
            self.assertIn(token, helper)
        self.assertIn("GLOBAL pcie_ecam_scan_device_functions", SOURCE)

    def test_device_scan_validates_inputs_before_stack_saves(self) -> None:
        helper = SOURCE[SOURCE.index("pcie_ecam_scan_device_functions:"):]
        self.assertLess(helper.index("ECAM_FUNCTION_PREPUSH_RECORD PCIE_ECAM_READ_CONTEXT.mcfg_info"), helper.index("push rbx"))
        self.assertIn("mov r11, [rax + MMIO_REGISTRY_INFO.entries_pointer]", helper)
        self.assertIn(".device_pre_invalid:", helper)

    def test_function_header_probe_reads_only_standard_header_dwords(self) -> None:
        start = SOURCE.index("pcie_ecam_read_function_header:")
        end = SOURCE.index("GLOBAL pcie_ecam_scan_device_functions", start)
        helper = SOURCE[start:end]
        self.assertEqual(helper.count("call pcie_ecam_read32"), 3)
        for token in ("mov r9d, 0x08", "mov r9d, 0x0C", "PCIE_ECAM_READ_STATUS_NOT_PRESENT"):
            self.assertIn(token, helper)
        self.assertIn("GLOBAL pcie_ecam_read_function_header", SOURCE)
        self.assertIn("test eax, eax\n    jnz .function_error", helper)

    def test_complete_leaf_and_pat_bits_are_checked(self) -> None:
        self.assertIn("(1 << 12)             ; large-page PAT bit", SOURCE)
        self.assertIn("(1 << 7)              ; 4-KiB PAT bit", SOURCE)
        self.assertIn("MMIO_RESOURCE_KIND_ECAM", SOURCE)
        self.assertIn("PAGING_RESULT.page_size", SOURCE)

    def test_no_pci_writes_or_paging_mutations_are_present(self) -> None:
        code = "\n".join(line.split(";", 1)[0] for line in SOURCE.lower().splitlines())
        for pattern in (
            r"\bin\s+", r"\bout\s+", r"\bwrmsr\b", r"\bmov\s+cr[0-4]\s*,",
            r"\binvlpg\b", r"\bpaging_commit_map", r"\bpci_config_write",
        ):
            with self.subTest(pattern=pattern):
                self.assertIsNone(re.search(pattern, code))
        self.assertIsNone(re.search(r"mov\s+(?:byte\s+|dword\s+|qword\s+)?\[(?!rsp\b)[^]]*\]\s*,", code))
        self.assertNotIn("call pcie_ecam_read32", ENTRY)
        self.assertNotIn("call pcie_ecam_authorize_resource", ENTRY)


if __name__ == "__main__":
    unittest.main(verbosity=2)
