#!/usr/bin/env python3
"""Reference and source-contract tests for read-only ECAM UC aperture preflight."""
from __future__ import annotations

from dataclasses import dataclass
from pathlib import Path
import unittest

ROOT = Path(__file__).resolve().parents[1]
UC_SOURCE = (ROOT / "kernel/bus/pcie_ecam_uc.asm").read_text(encoding="utf-8")
CACHE_SOURCE = (ROOT / "kernel/mm/cache_policy.asm").read_text(encoding="utf-8")
CACHE_ABI = (ROOT / "include/cache_policy.inc").read_text(encoding="utf-8")
MCFG_ABI = (ROOT / "include/mcfg_info.inc").read_text(encoding="utf-8")
PAGING_ABI = (ROOT / "include/paging.inc").read_text(encoding="utf-8")
BUILD = (ROOT / "build.sh").read_text(encoding="utf-8")
MAKEFILE = (ROOT / "Makefile").read_text(encoding="utf-8")

MCFG_VALID = 1 << 0
MCFG_PARTIAL = 1 << 1
MCFG_TRUNCATED = 1 << 2
MCFG_HAS_ALLOCATIONS = 1 << 3
MCFG_MALFORMED = 1 << 4
MCFG_ALLOWED_FLAGS = MCFG_VALID | MCFG_PARTIAL | MCFG_TRUNCATED | MCFG_HAS_ALLOCATIONS | MCFG_MALFORMED
CACHE_VALID = 1 << 0
CACHE_MTRR_ENABLED = 1 << 1
CACHE_FIXED_ENABLED = 1 << 2
CACHE_PAT0_WB = 1 << 3
CACHE_WC_SUPPORTED = 1 << 4
CACHE_ALLOWED_FLAGS = CACHE_VALID | CACHE_MTRR_ENABLED | CACHE_FIXED_ENABLED | CACHE_PAT0_WB | CACHE_WC_SUPPORTED
MAXPHYADDR_LEAF = 0x80000008
CR0_PG = 1 << 31
CR0_CD = 1 << 30
CR0_NW = 1 << 29
UINT64_MAX = (1 << 64) - 1


@dataclass(frozen=True)
class CpuInfo:
    max_extended_leaf: int = MAXPHYADDR_LEAF
    physical_address_bits: int = 48


@dataclass(frozen=True)
class CachePolicy:
    flags: int = CACHE_VALID | CACHE_MTRR_ENABLED | CACHE_PAT0_WB
    physical_address_bits: int = 48
    pat_msr: int = 0x0006060606060606  # eight entries WB by default
    cr0: int = CR0_PG
    reserved: int = 0
    live_pat_msr: int | None = None

    @property
    def pat_entry_3(self) -> int:
        return (self.pat_msr >> 24) & 0xFF


@dataclass(frozen=True)
class McfgAllocation:
    base: int
    start_bus: int
    end_bus: int
    reserved: int = 0

    @property
    def length(self) -> int:
        return (self.end_bus - self.start_bus + 1) << 20


@dataclass(frozen=True)
class McfgInventory:
    flags: int = MCFG_VALID | MCFG_HAS_ALLOCATIONS
    allocations: tuple[McfgAllocation, ...] = (McfgAllocation(0xE0000000, 0, 255),)
    source_count: int = 1
    rejected_count: int = 0


def address_fits(cpu: CpuInfo, address: int) -> bool:
    width = cpu.physical_address_bits
    return (
        cpu.max_extended_leaf >= MAXPHYADDR_LEAF
        and 36 <= width <= 52
        and 0 <= address <= UINT64_MAX
        and address < (1 << width)
    )


def range_is_uc(policy: CachePolicy, base: int, length: int) -> bool:
    if not (base >= 0 and length > 0 and base <= UINT64_MAX and length <= UINT64_MAX):
        return False
    if (base | length) & 0xFFF:
        return False
    if policy.flags & ~CACHE_ALLOWED_FLAGS:
        return False
    required = CACHE_VALID | CACHE_MTRR_ENABLED | CACHE_PAT0_WB
    if (policy.flags & required) != required or policy.reserved != 0:
        return False
    mode_mask = CR0_PG | CR0_CD | CR0_NW
    if (policy.cr0 & mode_mask) != CR0_PG:
        return False
    width = policy.physical_address_bits
    if not 32 <= width <= 52:
        return False
    end = base + length
    if end > UINT64_MAX or end > (1 << width) or base >= (1 << width):
        return False
    live_pat = policy.pat_msr if policy.live_pat_msr is None else policy.live_pat_msr
    if live_pat != policy.pat_msr:
        return False
    pat_entry_0 = policy.pat_msr & 0xFF
    return pat_entry_0 == 6 and policy.pat_entry_3 == 0  # PAT0=WB, PAT3=UC


def validate_uc_aperture(
    inventory: McfgInventory | None,
    cpu: CpuInfo | None,
    policy: CachePolicy | None,
    allocation_index: int,
) -> bool:
    if inventory is None or cpu is None or policy is None:
        return False
    if inventory.flags != (MCFG_VALID | MCFG_HAS_ALLOCATIONS):
        return False
    if not 1 <= len(inventory.allocations) <= 32:
        return False
    if inventory.source_count != len(inventory.allocations) or inventory.rejected_count != 0:
        return False
    if not 0 <= allocation_index < len(inventory.allocations):
        return False
    record = inventory.allocations[allocation_index]
    if record.base <= 0 or record.base & 0xFFFFF:
        return False
    if not 0 <= record.start_bus <= record.end_bus <= 255 or record.reserved != 0:
        return False
    length = record.length
    end = record.base + length
    if end > UINT64_MAX:
        return False
    if cpu.physical_address_bits != policy.physical_address_bits:
        return False
    if not address_fits(cpu, record.base) or not address_fits(cpu, end - 1):
        return False
    return range_is_uc(policy, record.base, length)


class EcamUcApertureReferenceTests(unittest.TestCase):
    def test_valid_full_aperture_with_pat3_uc(self) -> None:
        pat = 0x0006060606060606 & ~(0xFF << 24)
        policy = CachePolicy(pat_msr=pat)
        self.assertTrue(validate_uc_aperture(McfgInventory(), CpuInfo(), policy, 0))

    def test_non_uc_pat3_is_rejected(self) -> None:
        self.assertFalse(validate_uc_aperture(McfgInventory(), CpuInfo(), CachePolicy(), 0))

    def test_pat_entry_zero_must_remain_wb(self) -> None:
        pat = 0x0006060600060606 & ~0xFF
        policy = CachePolicy(pat_msr=pat)
        self.assertFalse(range_is_uc(policy, 0xE0000000, 1 << 28))

    def test_live_pat_change_invalidates_the_snapshot(self) -> None:
        snapshot = 0x0006060600060606
        policy = CachePolicy(pat_msr=snapshot, live_pat_msr=0x0006060606060606)
        self.assertFalse(range_is_uc(policy, 0xE0000000, 0x1000))

    def test_incomplete_or_malformed_mcfg_is_rejected(self) -> None:
        base = McfgInventory()
        for flags in (MCFG_HAS_ALLOCATIONS, MCFG_VALID | MCFG_MALFORMED | MCFG_HAS_ALLOCATIONS):
            with self.subTest(flags=flags):
                self.assertFalse(validate_uc_aperture(McfgInventory(flags=flags), CpuInfo(), CachePolicy(pat_msr=0x0006060600060606), 0))

    def test_partial_truncated_and_malformed_inventories_are_rejected(self) -> None:
        policy = CachePolicy(pat_msr=0x0006060600060606)
        invalid_flags = (
            MCFG_VALID | MCFG_PARTIAL | MCFG_HAS_ALLOCATIONS,
            MCFG_VALID | MCFG_TRUNCATED | MCFG_HAS_ALLOCATIONS,
            MCFG_VALID | MCFG_MALFORMED | MCFG_HAS_ALLOCATIONS,
        )
        for flags in invalid_flags:
            with self.subTest(flags=flags):
                self.assertFalse(validate_uc_aperture(McfgInventory(flags=flags), CpuInfo(), policy, 0))

    def test_inconsistent_mcfg_counters_are_rejected(self) -> None:
        policy = CachePolicy(pat_msr=0x0006060600060606)
        for inventory in (
            McfgInventory(source_count=2),
            McfgInventory(rejected_count=1),
        ):
            with self.subTest(inventory=inventory):
                self.assertFalse(validate_uc_aperture(inventory, CpuInfo(), policy, 0))

    def test_out_of_range_record_index_is_rejected(self) -> None:
        self.assertFalse(validate_uc_aperture(McfgInventory(), CpuInfo(), CachePolicy(pat_msr=0x0006060600060606), 1))

    def test_bad_base_bus_range_and_reserved_field_are_rejected(self) -> None:
        policy = CachePolicy(pat_msr=0x0006060600060606)
        bad_records = (
            McfgAllocation(0, 0, 0),
            McfgAllocation(0xE0001000, 0, 0),
            McfgAllocation(0xE0000000, 10, 9),
            McfgAllocation(0xE0000000, 0, 255, 1),
        )
        for record in bad_records:
            with self.subTest(record=record):
                inv = McfgInventory(allocations=(record,))
                self.assertFalse(validate_uc_aperture(inv, CpuInfo(), policy, 0))

    def test_cpu_and_cache_policy_widths_must_match(self) -> None:
        policy = CachePolicy(physical_address_bits=47, pat_msr=0x0006060600060606)
        self.assertFalse(validate_uc_aperture(McfgInventory(), CpuInfo(physical_address_bits=48), policy, 0))

    def test_aperture_last_byte_must_fit_maxphyaddr(self) -> None:
        inv = McfgInventory(allocations=(McfgAllocation(0xFF1000000, 0, 255),))
        cpu = CpuInfo(physical_address_bits=36)
        policy = CachePolicy(physical_address_bits=36, pat_msr=0x0006060600060606)
        self.assertFalse(validate_uc_aperture(inv, cpu, policy, 0))

    def test_range_end_at_maxphyaddr_limit_is_allowed(self) -> None:
        policy = CachePolicy(physical_address_bits=36, pat_msr=0x0006060600060606)
        self.assertTrue(range_is_uc(policy, 0xF00000000, 0x100000000))

    def test_range_crossing_maxphyaddr_limit_is_rejected(self) -> None:
        policy = CachePolicy(physical_address_bits=36, pat_msr=0x0006060600060606)
        self.assertFalse(range_is_uc(policy, 0xF00000000, 0x100001000))

    def test_misaligned_empty_and_wrapping_ranges_are_rejected(self) -> None:
        policy = CachePolicy(pat_msr=0x0006060600060606)
        for base, length in ((0xE0000001, 0x1000), (0xE0000000, 0), (UINT64_MAX - 0xFFF, 0x2000)):
            with self.subTest(base=base, length=length):
                self.assertFalse(range_is_uc(policy, base, length))

    def test_cache_mode_must_match_live_paging_and_cache_state(self) -> None:
        pat = 0x0006060600060606
        for cr0 in (0, CR0_PG | CR0_CD, CR0_PG | CR0_NW, CR0_PG | CR0_CD | CR0_NW):
            with self.subTest(cr0=cr0):
                self.assertFalse(range_is_uc(CachePolicy(pat_msr=pat, cr0=cr0), 0xE0000000, 0x1000))

    def test_invalid_cache_policy_flags_are_rejected(self) -> None:
        pat = 0x0006060600060606
        for flags in (0, CACHE_VALID, CACHE_VALID | CACHE_MTRR_ENABLED, CACHE_VALID | CACHE_MTRR_ENABLED | CACHE_PAT0_WB | (1 << 9)):
            with self.subTest(flags=flags):
                self.assertFalse(range_is_uc(CachePolicy(flags=flags, pat_msr=pat), 0xE0000000, 0x1000))

    def test_missing_cpu_leaf_and_unsupported_width_are_rejected(self) -> None:
        policy = CachePolicy(pat_msr=0x0006060600060606)
        for cpu in (CpuInfo(max_extended_leaf=0x80000007), CpuInfo(physical_address_bits=35), CpuInfo(physical_address_bits=53)):
            with self.subTest(cpu=cpu):
                self.assertFalse(validate_uc_aperture(McfgInventory(), cpu, policy, 0))


class EcamUcApertureAssemblyContractTests(unittest.TestCase):
    def test_uc_preflight_object_is_built_and_linked_into_both_kernels(self) -> None:
        self.assertIn('"$ROOT/kernel/bus/pcie_ecam_uc.asm"', BUILD)
        self.assertIn('"$BUILD/obj/kernel-pcie-ecam-uc.o"', BUILD)
        self.assertEqual(BUILD.count('"$BUILD/obj/kernel-pcie-ecam-uc.o"'), 3)

    def test_uc_preflight_binds_mcfg_cpu_and_cache_policy(self) -> None:
        for token in (
            'GLOBAL pcie_ecam_validate_uc_aperture',
            'MCFG_INFO.entry_count',
            'MCFG_INFO.source_count',
            'MCFG_INFO.rejected_count',
            'MCFG_FLAG_PARTIAL',
            'MCFG_FLAG_TRUNCATED',
            'MCFG_ALLOCATION.base_address',
            'CPU_INFO.physical_address_bits',
            'pcie_ecam_validate_physical_address',
            'cache_policy_range_is_uc',
        ):
            self.assertIn(token, UC_SOURCE)

    def test_uc_range_verifier_checks_pat_index_three_and_live_cr0(self) -> None:
        self.assertIn('GLOBAL cache_policy_range_is_uc', CACHE_SOURCE)
        self.assertIn('shr rax, 24', CACHE_SOURCE)
        self.assertIn('mov rdx, cr0', CACHE_SOURCE)
        self.assertIn('mov ecx, 0x277', CACHE_SOURCE)
        self.assertIn('rdmsr', CACHE_SOURCE)
        self.assertIn('cmp rax, [rbx + CACHE_POLICY_INFO.pat_msr]', CACHE_SOURCE)
        self.assertIn('CACHE_POLICY_ERROR_NOT_UC', CACHE_SOURCE)
        self.assertIn('%define CACHE_POLICY_ERROR_NOT_UC', CACHE_ABI)

    def test_generic_mapping_flags_select_pat_index_three(self) -> None:
        self.assertIn('PAGING_MAP_FLAG_PWT', PAGING_ABI)
        self.assertIn('PAGING_MAP_FLAG_PCD', PAGING_ABI)
        self.assertIn('cmp eax, PAGING_MAP_FLAG_CACHE_MASK', (ROOT / 'kernel/mm/paging.asm').read_text())

    def test_tests_are_part_of_firmware_validation(self) -> None:
        self.assertIn('tools/test_ecam_uc_aperture.py', MAKEFILE)
        self.assertIn('python3 tools/test_ecam_uc_aperture.py', MAKEFILE)

    def test_uc_preflight_has_no_device_io_or_page_table_activation(self) -> None:
        code = "\n".join(line.split(";", 1)[0] for line in UC_SOURCE.lower().splitlines())
        for forbidden in ("in eax", "out dx", "wrmsr", "mov cr3", "invlpg", "movnti"):
            self.assertNotIn(forbidden, code)
        cache_code = "\n".join(line.split(";", 1)[0] for line in CACHE_SOURCE.lower().splitlines())
        for forbidden in ("wrmsr", "mov cr3", "invlpg"):
            self.assertNotIn(forbidden, cache_code)


if __name__ == "__main__":
    unittest.main(verbosity=2)
