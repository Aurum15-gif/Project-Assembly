#!/usr/bin/env python3
"""Reference and source-contract tests for the page-table root inventory."""
from __future__ import annotations

from dataclasses import dataclass
from pathlib import Path
import unittest

ROOT = Path(__file__).resolve().parents[1]
ASM = (ROOT / "kernel/mm/paging_root_set.asm").read_text()
ENTRY = (ROOT / "kernel/entry.asm").read_text()
ALIAS = (ROOT / "kernel/mm/paging_alias_guard.asm").read_text()
SPACE = (ROOT / "kernel/mm/address_space_build.asm").read_text()
SPACE_ABI = (ROOT / "include/address_space_build.inc").read_text()
ROOT_ABI = (ROOT / "include/paging_root_set.inc").read_text()
BUILD = (ROOT / "build.sh").read_text()
MAKE = (ROOT / "Makefile").read_text()

PAGE = 4096
READY = 1
COMPLETE_SEALED = 7
VALID_ACTIVE_FIRMWARE = 1 | 2 | 8
VALID_INACTIVE = 1 | 4
EFI_LOADER_DATA = 2
EFI_BOOT_SERVICES_DATA = 4
EFI_MEMORY_WB = 1 << 3
MEMORY_RANGE_VALID_RESERVED = 1 | 4


@dataclass(frozen=True)
class Descriptor:
    kind: int
    flags: int
    base: int
    length: int
    attributes: int


def table_page_is_owned(pa: int, ranges: list[Descriptor]) -> bool:
    """Conservative firmware-table owner predicate used by the NASM model."""
    if pa < 0 or pa % PAGE or pa > (1 << 64) - PAGE:
        return False
    end = pa + PAGE
    overlaps = [d for d in ranges if d.base < end and pa < d.base + d.length]
    if len(overlaps) != 1:
        return False
    d = overlaps[0]
    if not (d.base <= pa and end <= d.base + d.length):
        return False
    if d.kind not in (EFI_LOADER_DATA, EFI_BOOT_SERVICES_DATA):
        return False
    if d.flags != MEMORY_RANGE_VALID_RESERVED:
        return False
    if (d.attributes & 0x1F) != EFI_MEMORY_WB:
        return False
    prohibited = (1 << 8) | (1 << 9) | (1 << 10) | (1 << 11) | (1 << 13) | (1 << 14) | (1 << 15) | (1 << 16) | (1 << 62) | (1 << 63)
    return not (d.attributes & prohibited)


@dataclass
class Root:
    pa: int
    info_identity: int
    cr3: int
    physical_bits: int = 48
    levels: int = 4
    virtual_bits: int = 48
    flags: int = VALID_INACTIVE
    resolver: int = 1
    resolver_cookie: int = 1
    owner_validator: int = 1
    owner_cookie: int = 1
    info_start: int | None = None
    la57_register: bool = False
    la57_flag: bool = False
    nxe_register: bool = False
    nxe_flag: bool = False
    pcid_register: bool = False
    pcid_flag: bool = False
    wp_register: bool = True
    wp_flag: bool = True
    global_register: bool = False
    global_flag: bool = False
    page_1g: bool = False

    @property
    def info_interval(self) -> tuple[int, int]:
        start = self.info_start if self.info_start is not None else 0x200000 + self.info_identity * PAGE
        return start, start + 64

    @property
    def mode_consistent(self) -> bool:
        depth_ok = (self.levels == 4 and self.virtual_bits == 48 and not self.la57_register and not self.la57_flag) or (self.levels == 5 and self.virtual_bits == 57 and self.la57_register and self.la57_flag)
        return depth_ok and self.nxe_register == self.nxe_flag and self.pcid_register == self.pcid_flag and self.wp_register == self.wp_flag and self.global_register == self.global_flag


class RootSet:
    def __init__(self, active: Root, capacity: int = 64):
        self.capacity = capacity
        self.generation = 1
        self.flags = COMPLETE_SEALED
        self.header = (0x100000, 0x100000 + 40)
        self.array = (0x110000, 0x110000 + capacity * 48)
        self.roots = [Root(**{**active.__dict__, "flags": VALID_ACTIVE_FIRMWARE})]
        self.active_pa = active.pa
        self.unused_slots_zero = True

    @staticmethod
    def _overlap(a: tuple[int, int], b: tuple[int, int]) -> bool:
        return a[0] < b[1] and b[0] < a[1]

    def _storage_valid(self, root: Root) -> bool:
        start, end = root.info_interval
        return start % 8 == 0 and end > start and end <= (1 << 64) and not self._overlap((start, end), self.header) and not self._overlap((start, end), self.array) and all(not self._overlap((start, end), other.info_interval) for other in self.roots if other is not root)

    def register(self, root: Root) -> bool:
        if self.flags != COMPLETE_SEALED:
            return False
        if root.flags != VALID_INACTIVE or not all((root.resolver, root.resolver_cookie, root.owner_validator, root.owner_cookie)):
            return False
        if root.pa % PAGE or root.pa >= (1 << root.physical_bits) or not root.mode_consistent or not self._storage_valid(root):
            return False
        if (root.cr3 & (((1 << root.physical_bits) - 1) & ~0xFFF)) != root.pa:
            return False
        active = next(r for r in self.roots if r.flags == VALID_ACTIVE_FIRMWARE)
        if (root.physical_bits, root.levels, root.virtual_bits) != (active.physical_bits, active.levels, active.virtual_bits):
            return False
        if any(r.pa == root.pa or r.info_identity == root.info_identity for r in self.roots):
            return False
        if len(self.roots) >= self.capacity or self.generation == (1 << 64) - 1:
            return False
        self.roots.append(root)
        self.generation += 1
        return True

    def unregister(self, pa: int, current_cr3: int) -> bool:
        if self.flags != COMPLETE_SEALED or pa == self.active_pa:
            return False
        if (current_cr3 & ~0xFFF) == pa:
            return False
        for i, root in enumerate(self.roots):
            if root.pa == pa:
                if root.flags != VALID_INACTIVE or self.generation == (1 << 64) - 1:
                    return False
                del self.roots[i]
                self.generation += 1
                return True
        return False

    def validate(self, current_cr3: int) -> bool:
        actives = [r for r in self.roots if r.flags == VALID_ACTIVE_FIRMWARE]
        if self.flags != COMPLETE_SEALED or len(actives) != 1 or not self.roots or self.roots[0].flags != VALID_ACTIVE_FIRMWARE or not self.unused_slots_zero:
            return False
        active = actives[0]
        mask = ((1 << active.physical_bits) - 1) & ~0xFFF
        if (current_cr3 & mask) != active.pa:
            return False
        if len({r.pa for r in self.roots}) != len(self.roots):
            return False
        if len({r.info_identity for r in self.roots}) != len(self.roots):
            return False
        return all(r.pa % PAGE == 0 and r.mode_consistent and self._storage_valid(r) and r.resolver and r.resolver_cookie and r.owner_validator and r.owner_cookie for r in self.roots)


class FirmwareOwnerTests(unittest.TestCase):
    def test_loader_data_and_boot_services_data_are_valid_owners(self):
        for kind in (EFI_LOADER_DATA, EFI_BOOT_SERVICES_DATA):
            self.assertTrue(table_page_is_owned(0x2000, [Descriptor(kind, MEMORY_RANGE_VALID_RESERVED, 0x1000, 0x3000, EFI_MEMORY_WB)]))

    def test_conventional_ram_and_runtime_memory_are_rejected(self):
        self.assertFalse(table_page_is_owned(0x2000, [Descriptor(7, MEMORY_RANGE_VALID_RESERVED, 0x1000, 0x3000, EFI_MEMORY_WB)]))
        self.assertFalse(table_page_is_owned(0x2000, [Descriptor(EFI_LOADER_DATA, MEMORY_RANGE_VALID_RESERVED, 0x1000, 0x3000, EFI_MEMORY_WB | (1 << 63))]))

    def test_non_wb_and_restrictive_attributes_are_rejected(self):
        for attributes in (1, EFI_MEMORY_WB | (1 << 8), EFI_MEMORY_WB | (1 << 15)):
            self.assertFalse(table_page_is_owned(0x2000, [Descriptor(EFI_LOADER_DATA, MEMORY_RANGE_VALID_RESERVED, 0x1000, 0x3000, attributes)]))

    def test_split_or_overlapping_descriptor_ownership_is_rejected(self):
        one = Descriptor(EFI_LOADER_DATA, MEMORY_RANGE_VALID_RESERVED, 0x1000, 0x1000, EFI_MEMORY_WB)
        two = Descriptor(EFI_BOOT_SERVICES_DATA, MEMORY_RANGE_VALID_RESERVED, 0x2000, 0x2000, EFI_MEMORY_WB)
        duplicate = Descriptor(EFI_LOADER_DATA, MEMORY_RANGE_VALID_RESERVED, 0x2000, 0x1000, EFI_MEMORY_WB)
        self.assertFalse(table_page_is_owned(0x1800, [one, two]))
        self.assertFalse(table_page_is_owned(0x2000, [two, duplicate]))

    def test_unaligned_or_overflowing_page_is_rejected(self):
        valid = [Descriptor(EFI_LOADER_DATA, MEMORY_RANGE_VALID_RESERVED, 0x1000, 0x4000, EFI_MEMORY_WB)]
        self.assertFalse(table_page_is_owned(0x2001, valid))
        self.assertFalse(table_page_is_owned((1 << 64) - PAGE, valid))


class RootSetLifecycleTests(unittest.TestCase):
    def setUp(self):
        self.roots = RootSet(Root(pa=0x1000, info_identity=1, cr3=0x1000))

    def test_active_root_set_validates_against_current_cr3(self):
        self.assertTrue(self.roots.validate(0x1000))
        self.assertFalse(self.roots.validate(0x2000))

    def test_register_inactive_root_and_generation(self):
        self.assertTrue(self.roots.register(Root(pa=0x5000, info_identity=2, cr3=0x5000)))
        self.assertEqual(self.roots.generation, 2)
        self.assertEqual(self.roots.flags, COMPLETE_SEALED)
        self.assertTrue(self.roots.validate(0x1000))

    def test_duplicate_root_or_info_record_is_rejected(self):
        self.assertFalse(self.roots.register(Root(pa=0x1000, info_identity=2, cr3=0x1000)))
        self.assertFalse(self.roots.register(Root(pa=0x5000, info_identity=1, cr3=0x5000)))

    def test_architectural_mode_mismatch_is_rejected(self):
        self.assertFalse(self.roots.register(Root(pa=0x5000, info_identity=2, cr3=0x5000, levels=5, virtual_bits=57)))

    def test_bad_cr3_or_maxphyaddr_is_rejected(self):
        self.assertFalse(self.roots.register(Root(pa=0x5000, info_identity=2, cr3=0x6000)))
        self.assertFalse(self.roots.register(Root(pa=1 << 48, info_identity=3, cr3=1 << 48)))

    def test_malformed_callbacks_and_flags_are_rejected(self):
        self.assertFalse(self.roots.register(Root(pa=0x5000, info_identity=2, cr3=0x5000, resolver_cookie=0)))
        self.assertFalse(self.roots.register(Root(pa=0x5000, info_identity=2, cr3=0x5000, owner_validator=0)))
        self.assertFalse(self.roots.register(Root(pa=0x5000, info_identity=2, cr3=0x5000, flags=VALID_ACTIVE_FIRMWARE)))

    def test_capacity_and_generation_exhaustion_fail_closed(self):
        small = RootSet(Root(pa=0x1000, info_identity=1, cr3=0x1000), capacity=1)
        self.assertFalse(small.register(Root(pa=0x5000, info_identity=2, cr3=0x5000)))
        self.roots.generation = (1 << 64) - 1
        self.assertFalse(self.roots.register(Root(pa=0x5000, info_identity=2, cr3=0x5000)))

    def test_unregister_inactive_root_only(self):
        self.assertTrue(self.roots.register(Root(pa=0x5000, info_identity=2, cr3=0x5000)))
        self.assertTrue(self.roots.unregister(0x5000, current_cr3=0x1000))
        self.assertEqual(len(self.roots.roots), 1)
        self.assertFalse(self.roots.unregister(0x1000, current_cr3=0x1000))
        self.assertFalse(self.roots.unregister(0x9000, current_cr3=0x1000))

    def test_root_current_cr3_cannot_be_removed_even_if_marked_inactive(self):
        self.assertTrue(self.roots.register(Root(pa=0x5000, info_identity=2, cr3=0x5000)))
        self.assertFalse(self.roots.unregister(0x5000, current_cr3=0x5000))

    def test_unsealed_or_corrupt_inventory_rejects_mutation_and_validation(self):
        self.roots.flags = READY
        self.assertFalse(self.roots.register(Root(pa=0x5000, info_identity=2, cr3=0x5000)))
        self.assertFalse(self.roots.validate(0x1000))

    def test_corrupted_unused_descriptor_slot_fails_closed(self):
        self.roots.unused_slots_zero = False
        self.assertFalse(self.roots.validate(0x1000))

    def test_multiple_active_roots_fail_validation(self):
        self.roots.roots.append(Root(pa=0x5000, info_identity=2, cr3=0x5000, flags=VALID_ACTIVE_FIRMWARE))
        self.assertFalse(self.roots.validate(0x1000))

    def test_active_root_must_remain_in_stable_slot_zero(self):
        inactive = Root(pa=0x5000, info_identity=2, cr3=0x5000)
        self.assertTrue(self.roots.register(inactive))
        self.roots.roots.reverse()
        self.assertFalse(self.roots.validate(0x1000))

    def test_paging_depth_and_la57_metadata_must_match_register_state(self):
        self.assertFalse(self.roots.register(Root(pa=0x5000, info_identity=2, cr3=0x5000, levels=5, virtual_bits=57, la57_flag=True, la57_register=False)))
        self.assertFalse(self.roots.register(Root(pa=0x5000, info_identity=2, cr3=0x5000, nxe_flag=True, nxe_register=False)))
        self.assertFalse(self.roots.register(Root(pa=0x5000, info_identity=2, cr3=0x5000, pcid_flag=True, pcid_register=False)))

    def test_paging_info_storage_must_not_overlap_rootset_objects(self):
        self.assertFalse(self.roots.register(Root(pa=0x5000, info_identity=2, cr3=0x5000, info_start=0x100010)))
        self.assertFalse(self.roots.register(Root(pa=0x5000, info_identity=2, cr3=0x5000, info_start=0x110010)))

    def test_paging_info_storage_intervals_must_not_overlap(self):
        self.assertTrue(self.roots.register(Root(pa=0x5000, info_identity=2, cr3=0x5000, info_start=0x300000)))
        self.assertFalse(self.roots.register(Root(pa=0x9000, info_identity=3, cr3=0x9000, info_start=0x300020)))


class SourceContractTests(unittest.TestCase):
    def test_startup_uses_a_trusted_uefi_root_descriptor_and_owner_callback(self):
        self.assertIn("call paging_root_set_init_active", ENTRY)
        self.assertIn("paging_resolve_uefi_identity", ENTRY)
        self.assertIn("paging_validate_uefi_table_owner", ENTRY)
        self.assertIn("MEMORY_MAP_INFO", ASM)
        self.assertIn("EFI_LOADER_DATA", ASM)
        self.assertIn("EFI_BOOT_SERVICES_DATA", ASM)

    def test_root_inventory_is_scanned_before_it_is_sealed(self):
        self.assertIn("mov edi, 3", ENTRY)
        self.assertIn("call paging_alias_guard_callback", ENTRY)
        self.assertIn("PAGING_ROOT_SET_FLAG_READY", ALIAS)
        self.assertIn("PAGING_ROOT_SET_FLAGS_REQUIRED", ALIAS)
        self.assertIn(".inventory_validation_success:", ALIAS)
        self.assertLess(ALIAS.index("call paging_alias_scan_table"), ALIAS.index(".inventory_validation_success:"))

    def test_mmio_registry_is_initialized_only_after_full_root_scan(self):
        self.assertLess(ENTRY.index("call paging_alias_guard_callback"), ENTRY.index("call mmio_registry_init"))
        self.assertIn("MMIO_REGISTRY_MAX_ENTRIES", ENTRY)
        self.assertNotIn("pcie_ecam_authorize_resource", ENTRY)

    def test_inactive_address_space_is_registered_before_build_seal(self):
        self.assertIn("EXTERN paging_root_set_register_inactive", SPACE)
        self.assertIn("call paging_root_set_register_inactive", SPACE)
        self.assertLess(SPACE.index("call paging_root_set_register_inactive"), SPACE.index("ADDRESS_SPACE_BUILD_FLAG_SEALED", SPACE.index("address_space_build_seal:")))
        self.assertIn("ADDRESS_SPACE_BUILD_ERROR_ROOT_REGISTRY", SPACE_ABI)
        self.assertIn("ADDRESS_SPACE_BUILD_CONTEXT_size != 72", SPACE_ABI)

    def test_root_removal_is_inactive_only_and_serialized(self):
        self.assertIn("GLOBAL paging_root_set_unregister_inactive", ASM)
        body = ASM.split("paging_root_set_unregister_inactive:", 1)[1]
        self.assertIn("test rax, 0x200", body)
        self.assertIn("lock cmpxchg qword [rel paging_global_mutation_lock]", body)
        self.assertIn(".unregister_active:", body)

    def test_inventory_integrity_checks_storage_aliases_and_live_mode_bits(self):
        self.assertIn("PAGING_INFO_size", ASM)
        self.assertIn(".validate_previous_info_disjoint:", ASM)
        self.assertIn(".register_source_previous_info_disjoint:", ASM)
        self.assertIn("the firmware-active root is the stable slot 0", ASM)
        self.assertIn(".validate_free_slots_zero:", ASM)
        self.assertIn("PAGING_FLAG_LA57", ASM)
        self.assertIn("PAGING_FLAG_NXE", ASM)
        self.assertIn("PAGING_FLAG_PCID", ASM)
        self.assertIn("PAGING_FLAG_WRITE_PROTECT", ASM)
        self.assertIn("PAGING_FLAG_GLOBAL_PAGES", ASM)
        self.assertIn(".init_zero_descriptors:", ASM)
        self.assertIn(".init_state:", ASM)

    def test_new_module_is_assembled_and_linked_into_both_kernels(self):
        self.assertIn('"$ROOT/kernel/mm/paging_root_set.asm"', BUILD)
        self.assertEqual(BUILD.count('"$BUILD/obj/kernel-paging-root-set.o"'), 3)

    def test_test_suite_is_wired_to_exactly_one_group(self):
        self.assertEqual(MAKE.count("python3 tools/test_paging_root_set.py"), 1)
        self.assertIn("tools/test_paging_root_set.py", MAKE.split("check-audit:", 1)[1].split("check-boot:", 1)[0])


if __name__ == "__main__":
    unittest.main(verbosity=2)
