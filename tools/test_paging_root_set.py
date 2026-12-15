#!/usr/bin/env python3
"""Reference and source-contract tests for the page-table root inventory."""
from __future__ import annotations

from dataclasses import dataclass
from pathlib import Path
import re
import unittest

ROOT = Path(__file__).resolve().parents[1]
ASM = (ROOT / "kernel/mm/paging_root_set.asm").read_text()
ENTRY = (ROOT / "kernel/entry.asm").read_text()
ALIAS = (ROOT / "kernel/mm/paging_alias_guard.asm").read_text()
SPACE = (ROOT / "kernel/mm/address_space_build.asm").read_text()
SPACE_ABI = (ROOT / "include/address_space_build.inc").read_text()
ROOT_ABI = (ROOT / "include/paging_root_set.inc").read_text()
MAP_POLICY = (ROOT / "kernel/mm/paging_map_policy.asm").read_text()
SPACE_IMPL = (ROOT / "kernel/mm/paging_space.asm").read_text()
ALIAS_ABI = (ROOT / "include/paging_alias_guard.inc").read_text()
BUILD = (ROOT / "build.sh").read_text()
MAKE = (ROOT / "Makefile").read_text()

PAGE = 4096
READY = 1
COMPLETE_SEALED = 7
VALID_ACTIVE_FIRMWARE = 1 | 2 | 8
VALID_ACTIVE_KERNEL = 1 | 2 | 32
VALID_INACTIVE = 1 | 4
RETIRING = 1 << 4
SPACE_VALID = 1 << 0
SPACE_SEALED = 1 << 1
SPACE_EVER_ACTIVATED = 1 << 2
SPACE_TLB_FLUSH_REQUIRED = 1 << 3
SPACE_RETIRING = 1 << 4
EFI_LOADER_DATA = 2
EFI_BOOT_SERVICES_DATA = 4
EFI_MEMORY_UC = 1 << 0
EFI_MEMORY_WC = 1 << 1
EFI_MEMORY_WT = 1 << 2
EFI_MEMORY_WB = 1 << 3
EFI_MEMORY_UCE = 1 << 4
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
    if not (d.attributes & EFI_MEMORY_WB):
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
    firmware_identity_validated: bool = False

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
        self.roots = [Root(**{**active.__dict__, "flags": VALID_ACTIVE_FIRMWARE, "firmware_identity_validated": True})]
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
        active = next(r for r in self.roots if r.flags in (VALID_ACTIVE_FIRMWARE, VALID_ACTIVE_KERNEL))
        if (root.physical_bits, root.levels, root.virtual_bits) != (active.physical_bits, active.levels, active.virtual_bits):
            return False
        if any(r.pa == root.pa or r.info_identity == root.info_identity for r in self.roots):
            return False
        if len(self.roots) >= self.capacity or self.generation == (1 << 64) - 1:
            return False
        self.roots.append(root)
        self.generation += 1
        return True

    def prepare_kernel_activation(self, pa: int, expected_generation: int, current_cr3: int) -> bool:
        if not self.validate(current_cr3) or self.generation != expected_generation:
            return False
        if self.generation == (1 << 64) - 1 or not self.roots or self.roots[0].flags != VALID_ACTIVE_FIRMWARE:
            return False
        if pa == self.active_pa:
            return False
        matches = [r for r in self.roots[1:] if r.pa == pa and r.flags == VALID_INACTIVE]
        if len(matches) != 1:
            return False
        candidate = matches[0]
        mask = ((1 << candidate.physical_bits) - 1) & ~0xFFF
        return (not candidate.firmware_identity_validated and candidate.mode_consistent
                and candidate.pa % PAGE == 0 and (candidate.cr3 & mask) == candidate.pa
                and (not candidate.pcid_register or (candidate.cr3 & 0xFFF) == 0)
                and candidate.info_identity != self.roots[0].info_identity)

    def simulate_kernel_activation(self, pa: int) -> bool:
        if not self.roots or self.roots[0].flags != VALID_ACTIVE_FIRMWARE:
            return False
        candidates = [r for r in self.roots[1:] if r.pa == pa and r.flags == VALID_INACTIVE]
        if len(candidates) != 1:
            return False
        self.roots[0].flags = VALID_INACTIVE
        candidates[0].flags = VALID_ACTIVE_KERNEL
        self.active_pa = pa
        self.generation += 1
        return True

    def activate_kernel_root(self, pa: int, expected_generation: int, current_cr3: int,
                             space: dict) -> tuple[bool, int]:
        """Model of paging_root_set_activate_kernel_root -> (ok, live CR3)."""
        if not self.prepare_kernel_activation(pa, expected_generation, current_cr3):
            return False, current_cr3
        if space.get("flags") != {"valid", "sealed", "flush"} or space.get("pcid") != 0:
            return False, current_cr3
        if space.get("root") != pa or space.get("activation_generation", 0) == (1 << 64) - 1:
            return False, current_cr3
        before = self.generation
        assert self.simulate_kernel_activation(pa)
        assert self.generation == before + 1
        space["flags"] = {"valid", "sealed", "ever_activated"}
        space["activation_generation"] = space.get("activation_generation", 0) + 1
        new_cr3 = pa  # PCID 0, no-flush bit clear
        assert self.validate(new_cr3)
        return True, new_cr3

    def switch_active_root(
        self,
        pa: int,
        expected_generation: int,
        current_cr3: int,
        target_space: dict,
        current_space: dict,
        *,
        online_count: int = 1,
        ipi_enabled: bool = False,
    ) -> tuple[bool, int]:
        """Model the BSP-only sealed kernel-root switch -> (ok, live CR3)."""
        if (
            not self.validate(current_cr3)
            or self.generation != expected_generation
            or self.generation == (1 << 64) - 1
            or online_count != 1
            or ipi_enabled
        ):
            return False, current_cr3
        active = [r for r in self.roots if r.flags == VALID_ACTIVE_KERNEL]
        target = [r for r in self.roots if r.pa == pa and r.flags == VALID_INACTIVE]
        if len(active) != 1 or len(target) != 1:
            return False, current_cr3
        source_root, target_root = active[0], target[0]
        if (
            source_root.firmware_identity_validated
            or target_root.firmware_identity_validated
            or pa == source_root.pa
            or (current_cr3 & ~0xFFF) != source_root.pa
            or current_space.get("flags") != {"valid", "sealed", "ever_activated"}
            or target_space.get("flags") != {"valid", "sealed", "flush"}
            or current_space.get("pcid") != 0
            or target_space.get("pcid") != 0
            or current_space.get("root") != source_root.pa
            or target_space.get("root") != target_root.pa
            or current_space.get("activation_generation", 0) == 0
            or target_space.get("activation_generation", 0) == 0
            or target_space.get("activation_generation", 0) == (1 << 64) - 1
        ):
            return False, current_cr3

        source_root.flags = VALID_INACTIVE
        target_root.flags = VALID_ACTIVE_KERNEL
        current_space["flags"] = {"valid", "sealed", "flush"}
        target_space["flags"] = {"valid", "sealed", "ever_activated"}
        target_space["activation_generation"] += 1
        self.active_pa = pa
        self.generation += 1
        new_cr3 = pa  # PCID 0; every switch performs a flushing CR3 reload.
        assert self.validate(new_cr3)
        return True, new_cr3

    def unregister(self, pa: int, current_cr3: int) -> bool:
        if self.flags != COMPLETE_SEALED or pa == self.active_pa:
            return False
        if (current_cr3 & ~0xFFF) == pa:
            return False
        for i, root in enumerate(self.roots):
            if root.pa == pa:
                # A retiring descriptor remains visible to alias scans until a
                # separate page-table reclamation proof exists.
                if root.flags != VALID_INACTIVE or self.generation == (1 << 64) - 1:
                    return False
                del self.roots[i]
                self.generation += 1
                return True
        return False

    def retire(self, pa: int, current_cr3: int, space: dict) -> bool:
        if self.flags != COMPLETE_SEALED or pa == self.active_pa:
            return False
        if (current_cr3 & ~0xFFF) == pa:
            return False
        if not space.get("ledger_valid", False) or space.get("root_pa") != pa or space.get("pcid") != 0:
            return False
        storage = [space.get("space_info_interval"), space.get("context_interval"), space.get("target_info_interval"), space.get("active_info_interval")]
        if any(not isinstance(interval, tuple) or len(interval) != 2 or interval[0] < 0 or interval[1] <= interval[0] or interval[1] > (1 << 64) for interval in storage):
            return False
        if any(self._overlap(storage[i], storage[j]) for i in range(len(storage)) for j in range(i + 1, len(storage))):
            return False
        flags = space.get("flags", 0)
        if not (flags & SPACE_VALID and flags & SPACE_TLB_FLUSH_REQUIRED):
            return False
        if flags & (SPACE_SEALED | SPACE_EVER_ACTIVATED | SPACE_RETIRING):
            return False
        if space.get("generation", 0) <= 0 or space["generation"] == (1 << 64) - 1:
            return False
        if self.generation == (1 << 64) - 1:
            return False
        for root in self.roots:
            if root.pa == pa:
                if root.flags != VALID_INACTIVE:
                    return False
                root.flags |= RETIRING
                space["flags"] |= SPACE_RETIRING
                space["generation"] += 1
                self.generation += 1
                return True
        return False

    def validate(self, current_cr3: int) -> bool:
        actives = [r for r in self.roots if r.flags in (VALID_ACTIVE_FIRMWARE, VALID_ACTIVE_KERNEL)]
        if self.flags != COMPLETE_SEALED or len(actives) != 1 or not self.roots or not self.unused_slots_zero:
            return False
        if actives[0].flags == VALID_ACTIVE_FIRMWARE and self.roots[0] is not actives[0]:
            return False
        active = actives[0]
        if active.flags == VALID_ACTIVE_FIRMWARE and not active.firmware_identity_validated:
            return False
        if active.flags == VALID_ACTIVE_KERNEL and active.firmware_identity_validated:
            return False
        mask = ((1 << active.physical_bits) - 1) & ~0xFFF
        if (current_cr3 & mask) != active.pa:
            return False
        if len({r.pa for r in self.roots}) != len(self.roots):
            return False
        if len({r.info_identity for r in self.roots}) != len(self.roots):
            return False
        return all(r.flags in (VALID_INACTIVE, VALID_INACTIVE | RETIRING, VALID_ACTIVE_FIRMWARE, VALID_ACTIVE_KERNEL) and r.pa % PAGE == 0 and r.mode_consistent and self._storage_valid(r) and r.resolver and r.resolver_cookie and r.owner_validator and r.owner_cookie for r in self.roots)


class FirmwareOwnerTests(unittest.TestCase):
    def test_loader_data_and_boot_services_data_are_valid_owners(self):
        for kind in (EFI_LOADER_DATA, EFI_BOOT_SERVICES_DATA):
            self.assertTrue(table_page_is_owned(0x2000, [Descriptor(kind, MEMORY_RANGE_VALID_RESERVED, 0x1000, 0x3000, EFI_MEMORY_WB)]))

    def test_conventional_ram_and_runtime_memory_are_rejected(self):
        self.assertFalse(table_page_is_owned(0x2000, [Descriptor(7, MEMORY_RANGE_VALID_RESERVED, 0x1000, 0x3000, EFI_MEMORY_WB)]))
        self.assertFalse(table_page_is_owned(0x2000, [Descriptor(EFI_LOADER_DATA, MEMORY_RANGE_VALID_RESERVED, 0x1000, 0x3000, EFI_MEMORY_WB | (1 << 63))]))

    def test_combined_cacheability_capabilities_are_valid_when_wb_is_supported(self):
        capabilities = EFI_MEMORY_UC | EFI_MEMORY_WC | EFI_MEMORY_WT | EFI_MEMORY_WB | EFI_MEMORY_UCE
        descriptor = Descriptor(
            EFI_BOOT_SERVICES_DATA, MEMORY_RANGE_VALID_RESERVED, 0x1000, 0x3000, capabilities
        )
        self.assertTrue(table_page_is_owned(0x2000, [descriptor]))
        self.assertIn("test rax, EFI_MEMORY_WB", ASM)
        self.assertNotIn("cmp ecx, EFI_MEMORY_WB", ASM)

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


    def test_kernel_root_handoff_preflight_is_read_only_and_generation_sealed(self):
        self.assertTrue(self.roots.register(Root(pa=0x5000, info_identity=2, cr3=0x5000)))
        before = (self.roots.generation, [r.flags for r in self.roots.roots], self.roots.active_pa)
        self.assertTrue(self.roots.prepare_kernel_activation(0x5000, self.roots.generation, 0x1000))
        self.assertEqual((self.roots.generation, [r.flags for r in self.roots.roots], self.roots.active_pa), before)
        self.assertFalse(self.roots.prepare_kernel_activation(0x5000, self.roots.generation - 1, 0x1000))
        self.assertFalse(self.roots.prepare_kernel_activation(0x9000, self.roots.generation, 0x1000))

    def test_kernel_handoff_requires_pcid_zero_in_candidate_cr3(self):
        candidate = Root(pa=0x5000, info_identity=2, cr3=0x5001, pcid_register=True, pcid_flag=True)
        self.assertTrue(self.roots.register(candidate))
        self.assertFalse(self.roots.prepare_kernel_activation(0x5000, self.roots.generation, 0x1000))

    def test_kernel_handoff_rejects_firmware_provenance_and_cr3_mismatch(self):
        self.assertTrue(self.roots.register(Root(pa=0x5000, info_identity=2, cr3=0x5000)))
        self.roots.roots[1].firmware_identity_validated = True
        self.assertFalse(self.roots.prepare_kernel_activation(0x5000, self.roots.generation, 0x1000))
        self.roots.roots[1].firmware_identity_validated = False
        self.roots.roots[1].cr3 = 0x9000
        self.assertFalse(self.roots.prepare_kernel_activation(0x5000, self.roots.generation, 0x1000))

    def test_kernel_active_root_rejects_firmware_provenance_flag(self):
        self.assertTrue(self.roots.register(Root(pa=0x5000, info_identity=2, cr3=0x5000)))
        self.assertTrue(self.roots.simulate_kernel_activation(0x5000))
        self.roots.roots[1].firmware_identity_validated = True
        self.assertFalse(self.roots.validate(0x5000))

    def _sealed_space(self, pa=0x5000):
        return {"flags": {"valid", "sealed", "flush"}, "pcid": 0, "root": pa, "activation_generation": 0}

    def test_kernel_root_activation_switches_cr3_and_publishes_handoff(self):
        self.assertTrue(self.roots.register(Root(pa=0x5000, info_identity=2, cr3=0x5000)))
        space = self._sealed_space()
        generation = self.roots.generation
        ok, cr3 = self.roots.activate_kernel_root(0x5000, generation, 0x1000, space)
        self.assertTrue(ok)
        self.assertEqual(cr3, 0x5000)
        self.assertEqual(self.roots.generation, generation + 1)
        self.assertEqual([r.flags for r in self.roots.roots], [VALID_INACTIVE, VALID_ACTIVE_KERNEL])
        self.assertEqual(space["flags"], {"valid", "sealed", "ever_activated"})
        self.assertEqual(space["activation_generation"], 1)
        # A second handoff is refused: the firmware root is no longer active.
        ok, cr3 = self.roots.activate_kernel_root(0x5000, self.roots.generation, cr3, self._sealed_space())
        self.assertFalse(ok)
        self.assertEqual(cr3, 0x5000)

    def test_kernel_root_activation_refuses_without_mutation(self):
        self.assertTrue(self.roots.register(Root(pa=0x5000, info_identity=2, cr3=0x5000)))
        cases = (
            (0x5000, self.roots.generation - 1, self._sealed_space()),           # stale generation
            (0x9000, self.roots.generation, self._sealed_space(0x9000)),        # unknown root
            (0x5000, self.roots.generation, {**self._sealed_space(), "flags": {"valid", "flush"}}),  # not sealed
            (0x5000, self.roots.generation, {**self._sealed_space(), "pcid": 1}),
            (0x5000, self.roots.generation, {**self._sealed_space(), "root": 0x6000}),
            (0x5000, self.roots.generation, {**self._sealed_space(), "activation_generation": (1 << 64) - 1}),
        )
        for pa, generation, space in cases:
            before = (self.roots.generation, [r.flags for r in self.roots.roots], self.roots.active_pa, dict(space))
            ok, cr3 = self.roots.activate_kernel_root(pa, generation, 0x1000, space)
            self.assertFalse(ok)
            self.assertEqual(cr3, 0x1000)
            self.assertEqual((self.roots.generation, [r.flags for r in self.roots.roots], self.roots.active_pa, space), before)

    def test_process_root_activation_roundtrip_flushes_both_roots(self):
        self.assertTrue(self.roots.register(Root(pa=0x5000, info_identity=2, cr3=0x5000)))
        kernel_space = self._sealed_space()
        ok, cr3 = self.roots.activate_kernel_root(
            0x5000, self.roots.generation, 0x1000, kernel_space
        )
        self.assertTrue(ok)
        self.assertTrue(self.roots.register(Root(pa=0x9000, info_identity=3, cr3=0x9000)))
        process_space = {
            "flags": {"valid", "sealed", "flush"},
            "pcid": 0,
            "root": 0x9000,
            "activation_generation": 1,
        }

        generation = self.roots.generation
        ok, cr3 = self.roots.switch_active_root(
            0x9000, generation, cr3, process_space, kernel_space
        )
        self.assertTrue(ok)
        self.assertEqual(cr3, 0x9000)
        self.assertEqual(self.roots.generation, generation + 1)
        self.assertEqual(self.roots.active_pa, 0x9000)
        self.assertEqual(kernel_space["flags"], {"valid", "sealed", "flush"})
        self.assertEqual(process_space["flags"], {"valid", "sealed", "ever_activated"})
        self.assertEqual(process_space["activation_generation"], 2)

        generation = self.roots.generation
        ok, cr3 = self.roots.switch_active_root(
            0x5000, generation, cr3, kernel_space, process_space
        )
        self.assertTrue(ok)
        self.assertEqual(cr3, 0x5000)
        self.assertEqual(self.roots.active_pa, 0x5000)
        self.assertEqual(process_space["flags"], {"valid", "sealed", "flush"})
        self.assertEqual(kernel_space["flags"], {"valid", "sealed", "ever_activated"})
        self.assertEqual(kernel_space["activation_generation"], 2)
        self.assertTrue(self.roots.validate(cr3))

    def test_process_root_switch_rejects_smp_pcid_and_stale_state_without_mutation(self):
        self.assertTrue(self.roots.register(Root(pa=0x5000, info_identity=2, cr3=0x5000)))
        kernel_space = self._sealed_space()
        ok, cr3 = self.roots.activate_kernel_root(
            0x5000, self.roots.generation, 0x1000, kernel_space
        )
        self.assertTrue(ok)
        self.assertTrue(self.roots.register(Root(pa=0x9000, info_identity=3, cr3=0x9000)))
        process_space = {
            "flags": {"valid", "sealed", "flush"},
            "pcid": 0,
            "root": 0x9000,
            "activation_generation": 1,
        }
        cases = (
            {"online_count": 2},
            {"ipi_enabled": True},
        )
        for kwargs in cases:
            before = (
                self.roots.generation,
                self.roots.active_pa,
                [r.flags for r in self.roots.roots],
                dict(kernel_space),
                dict(process_space),
            )
            ok, unchanged_cr3 = self.roots.switch_active_root(
                0x9000, self.roots.generation, cr3, process_space, kernel_space, **kwargs
            )
            self.assertFalse(ok)
            self.assertEqual(unchanged_cr3, cr3)
            self.assertEqual(
                (
                    self.roots.generation,
                    self.roots.active_pa,
                    [r.flags for r in self.roots.roots],
                    kernel_space,
                    process_space,
                ),
                before,
            )

        bad_process_space = {**process_space, "pcid": 1}
        before = (self.roots.generation, [r.flags for r in self.roots.roots])
        ok, unchanged_cr3 = self.roots.switch_active_root(
            0x9000, self.roots.generation - 1, cr3, process_space, kernel_space
        )
        self.assertFalse(ok)
        self.assertEqual(unchanged_cr3, cr3)
        ok, unchanged_cr3 = self.roots.switch_active_root(
            0x9000, self.roots.generation, cr3, bad_process_space, kernel_space
        )
        self.assertFalse(ok)
        self.assertEqual(unchanged_cr3, cr3)
        self.assertEqual((self.roots.generation, [r.flags for r in self.roots.roots]), before)

    def test_activation_backend_ordering_contract(self):
        body = ASM.split("paging_root_set_activate_kernel_root:", 1)[1].split("paging_root_set_switch_active_root:", 1)[0]
        code = "\n".join(line.split(";", 1)[0] for line in body.splitlines())
        order = [
            "call paging_root_set_prepare_kernel_activation",
            "test rax, 0x200",
            "call paging_global_lock_try_acquire",
            "call paging_root_set_validate_locked",
            "call paging_smp_mutations_allowed",
            "cmp rax, r13",
            "(PAGING_SPACE_FLAG_VALID | PAGING_SPACE_FLAG_SEALED | PAGING_SPACE_FLAG_TLB_FLUSH_REQUIRED)",
            "mfence",
            "mov cr3, rax",
            "mov rax, cr4",
            "test rax, (1 << 7)",
            "jz .act_pge_flush_done",
            "xor rcx, (1 << 7)",
            "mov cr4, rcx",
            "mov cr4, rax",
            ".act_pge_flush_done:",
            "mov rax, cr3",
            "bt rax, 63",
            "(PAGING_ROOT_FLAG_VALID | PAGING_ROOT_FLAG_INACTIVE)\n",
            "(PAGING_ROOT_FLAG_VALID | PAGING_ROOT_FLAG_ACTIVE | PAGING_ROOT_FLAG_KERNEL_COVERED)",
            "inc qword [rbx + PAGING_ROOT_SET_INFO.generation]",
            "PAGING_SPACE_FLAG_EVER_ACTIVATED",
            "inc qword [r14 + PAGING_SPACE_INFO.activation_generation]",
        ]
        position = 0
        for token in order:
            index = code.find(token, position)
            self.assertGreaterEqual(index, 0, token)
            position = index + len(token)
        # Post-switch validation precedes the lock release on the success path.
        tail = code[code.index("inc qword [r14 + PAGING_SPACE_INFO.activation_generation]"):]
        self.assertLess(tail.index("call paging_root_set_validate_locked"), tail.index("call paging_global_lock_release"))
        self.assertLess(code.index("jz .act_pge_flush_done"), code.index("mov cr4, rcx"))
        self.assertLess(code.index("mov cr3, rax"), code.index("test rax, (1 << 7)"))
        # Exactly one CR3 write; CR3 is loaded with the bare root PA (PCID 0).
        self.assertEqual(len(re.findall(r"\bmov\s+cr3\s*,", code)), 1)
        self.assertIn("mov rax, r12", code.split("mov cr3, rax")[0].rsplit("mfence", 1)[1])
        self.assertNotIn("invlpg", code.lower())
        self.assertNotIn("invpcid", code.lower())
        self.assertNotIn("sti", re.findall(r"\b\w+\b", code))

    def test_inventory_accepts_kernel_active_root_after_handoff(self):
        self.assertTrue(self.roots.register(Root(pa=0x5000, info_identity=2, cr3=0x5000)))
        self.assertTrue(self.roots.prepare_kernel_activation(0x5000, self.roots.generation, 0x1000))
        self.assertTrue(self.roots.simulate_kernel_activation(0x5000))
        self.assertEqual(self.roots.roots[0].flags, VALID_INACTIVE)
        self.assertEqual(self.roots.roots[1].flags, VALID_ACTIVE_KERNEL)
        self.assertTrue(self.roots.validate(0x5000))
        self.assertFalse(self.roots.validate(0x1000))
        self.assertTrue(self.roots.register(Root(pa=0x9000, info_identity=3, cr3=0x9000)))
        self.assertTrue(self.roots.validate(0x5000))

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


class RootRetirementTests(unittest.TestCase):
    def setUp(self):
        self.roots = RootSet(Root(pa=0x1000, info_identity=1, cr3=0x1000))
        self.inactive = Root(pa=0x5000, info_identity=2, cr3=0x5000)
        self.assertTrue(self.roots.register(self.inactive))
        self.space = {
            "root_pa": 0x5000,
            "flags": SPACE_VALID | SPACE_TLB_FLUSH_REQUIRED,
            "generation": 7,
            "pcid": 0,
            "ledger_valid": True,
            "mapping_count": 3,
            "space_info_interval": (0x400000, 0x400040),
            "context_interval": (0x410000, 0x410050),
            "target_info_interval": self.inactive.info_interval,
            "active_info_interval": self.roots.roots[0].info_interval,
        }

    def test_retire_marks_root_and_space_without_removing_root_from_scan_set(self):
        self.assertTrue(self.roots.retire(0x5000, 0x1000, self.space))
        self.assertEqual(self.inactive.flags, VALID_INACTIVE | RETIRING)
        self.assertTrue(self.space["flags"] & SPACE_RETIRING)
        self.assertEqual(self.space["generation"], 8)
        self.assertEqual(self.roots.generation, 3)
        self.assertEqual(len(self.roots.roots), 2)
        self.assertTrue(self.roots.validate(0x1000))

    def test_retirement_preserves_existing_mapping_ledger_for_unmap(self):
        self.assertTrue(self.roots.retire(0x5000, 0x1000, self.space))
        self.assertEqual(self.space["mapping_count"], 3)
        # Retirement is a stop-new-maps state, not an implicit PTE deletion.
        self.assertTrue(self.space["flags"] & SPACE_RETIRING)

    def test_active_root_cannot_be_retired(self):
        active_space = dict(self.space, root_pa=0x1000)
        self.assertFalse(self.roots.retire(0x1000, 0x1000, active_space))

    def test_space_root_must_match_requested_root(self):
        self.assertFalse(self.roots.retire(0x5000, 0x1000, dict(self.space, root_pa=0x9000)))

    def test_invalid_or_incomplete_mapping_ledger_blocks_retirement(self):
        self.assertFalse(self.roots.retire(0x5000, 0x1000, dict(self.space, ledger_valid=False)))

    def test_sealed_or_ever_activated_space_cannot_be_retired(self):
        self.assertFalse(self.roots.retire(0x5000, 0x1000, dict(self.space, flags=self.space["flags"] | SPACE_SEALED)))
        self.assertFalse(self.roots.retire(0x5000, 0x1000, dict(self.space, flags=self.space["flags"] | SPACE_EVER_ACTIVATED)))

    def test_missing_tlb_flush_requirement_blocks_retirement(self):
        self.assertFalse(self.roots.retire(0x5000, 0x1000, dict(self.space, flags=SPACE_VALID)))

    def test_nonzero_pcid_blocks_retirement(self):
        self.assertFalse(self.roots.retire(0x5000, 0x1000, dict(self.space, pcid=1)))

    def test_retirement_is_one_shot(self):
        self.assertTrue(self.roots.retire(0x5000, 0x1000, self.space))
        self.assertFalse(self.roots.retire(0x5000, 0x1000, self.space))

    def test_generation_exhaustion_fails_before_publication(self):
        self.roots.generation = (1 << 64) - 1
        original_flags = self.inactive.flags
        self.assertFalse(self.roots.retire(0x5000, 0x1000, self.space))
        self.assertEqual(self.inactive.flags, original_flags)
        self.assertFalse(self.space["flags"] & SPACE_RETIRING)

    def test_space_generation_exhaustion_fails_before_publication(self):
        self.space["generation"] = (1 << 64) - 1
        original_flags = self.inactive.flags
        self.assertFalse(self.roots.retire(0x5000, 0x1000, self.space))
        self.assertEqual(self.inactive.flags, original_flags)

    def test_retiring_root_remains_registered_until_reclamation_stage(self):
        self.assertTrue(self.roots.retire(0x5000, 0x1000, self.space))
        self.assertFalse(self.roots.unregister(0x5000, current_cr3=0x1000))
        self.assertEqual(len(self.roots.roots), 2)

    def test_lifecycle_records_must_not_alias_target_or_active_paging_info(self):
        for key in ("space_info_interval", "context_interval"):
            bad = dict(self.space)
            bad[key] = bad["target_info_interval"]
            self.assertFalse(self.roots.retire(0x5000, 0x1000, bad))
            bad = dict(self.space)
            bad[key] = bad["active_info_interval"]
            self.assertFalse(self.roots.retire(0x5000, 0x1000, bad))

    def test_target_and_active_paging_info_must_be_disjoint(self):
        bad = dict(self.space, active_info_interval=self.space["target_info_interval"])
        self.assertFalse(self.roots.retire(0x5000, 0x1000, bad))

    def test_lifecycle_storage_interval_wrap_is_rejected(self):
        bad = dict(self.space, context_interval=((1 << 64) - 16, (1 << 64) + 16))
        self.assertFalse(self.roots.retire(0x5000, 0x1000, bad))


class SourceContractTests(unittest.TestCase):
    def test_checked_table_resolver_and_mask_encodings_are_declared(self):
        self.assertIn("EXTERN paging_space_checked_table_resolver", ASM)
        self.assertIn("GLOBAL paging_space_checked_table_resolver", SPACE_IMPL)
        self.assertNotIn("and rdx, 0x000FFFFFFFFFF000", ASM)
        self.assertEqual(ASM.count("%macro FINALIZE_DISJOINT 4"), 2)
        self.assertEqual(ASM.count("%unmacro FINALIZE_DISJOINT 4"), 2)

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
        self.assertIn("ADDRESS_SPACE_BUILD_CONTEXT_size != 80", SPACE_ABI)
        self.assertIn("ADDRESS_SPACE_MAPPING_OWNER_CONTEXT_size != 40", SPACE_ABI)

    def test_root_removal_is_inactive_only_and_serialized(self):
        self.assertIn("GLOBAL paging_root_set_unregister_inactive", ASM)
        body = ASM.split("paging_root_set_unregister_inactive:", 1)[1]
        self.assertIn("test rax, 0x200", body)
        self.assertIn("call paging_global_lock_try_acquire", body)
        self.assertIn("call paging_global_lock_release", body)
        self.assertIn("call paging_smp_mutations_allowed", body)
        self.assertIn(".unregister_active:", body)

    def test_inventory_integrity_checks_storage_aliases_and_live_mode_bits(self):
        self.assertIn("PAGING_INFO_size", ASM)
        self.assertIn(".validate_previous_info_disjoint:", ASM)
        self.assertIn(".register_source_previous_info_disjoint:", ASM)
        self.assertIn("the inherited firmware root remains slot 0", ASM)
        self.assertIn(".validate_free_slots_zero:", ASM)
        self.assertIn("PAGING_FLAG_LA57", ASM)
        self.assertIn("PAGING_FLAG_NXE", ASM)
        self.assertIn("PAGING_FLAG_PCID", ASM)
        self.assertIn("PAGING_FLAG_WRITE_PROTECT", ASM)
        self.assertIn("PAGING_FLAG_GLOBAL_PAGES", ASM)
        self.assertIn(".init_zero_descriptors:", ASM)
        self.assertIn(".init_state:", ASM)

    def test_retirement_api_is_atomic_and_keeps_root_in_inventory(self):
        self.assertIn("GLOBAL paging_root_set_retire_inactive", ASM)
        body = ASM.split("paging_root_set_retire_inactive:", 1)[1].split("paging_root_set_unregister_inactive:", 1)[0]
        self.assertIn("call paging_global_lock_try_acquire", body)
        self.assertIn("call paging_global_lock_release", body)
        self.assertIn("call paging_smp_mutations_allowed", body)
        self.assertIn("call paging_root_set_validate_locked", body)
        self.assertIn("call paging_space_validate_pair", body)
        self.assertIn("call paging_space_validate_ledger", body)
        self.assertGreaterEqual(body.count("call paging_space_ranges_disjoint"), 10)
        self.assertIn("All lifecycle records and both PAGING_INFO snapshots must be disjoint", body)
        self.assertIn("PAGING_ROOT_FLAG_RETIRING", body)
        self.assertIn("PAGING_SPACE_FLAG_RETIRING", body)
        self.assertNotIn("call paging_root_set_unregister_inactive", body)

    def test_alias_guard_scans_retiring_roots_and_mapping_policy_blocks_new_maps(self):
        self.assertIn("PAGING_ROOT_FLAG_RETIRING", ALIAS_ABI)
        self.assertIn("PAGING_ROOT_FLAG_RETIRING", ALIAS)
        self.assertIn("paging_mapping_target_retirement_check", MAP_POLICY)
        self.assertIn("call paging_root_set_validate_locked", MAP_POLICY)
        self.assertIn("PAGING_ROOT_FLAG_RETIRING", MAP_POLICY)

    def test_retirement_rejects_new_ledger_rows_and_activation_but_allows_unmap(self):
        register = SPACE_IMPL.split("paging_space_register_verified:", 1)[1].split("paging_space_unregister_unmapped:", 1)[0]
        self.assertIn("PAGING_SPACE_FLAG_RETIRING", register)
        seal = SPACE_IMPL.split("paging_space_seal_for_activation:", 1)[1]
        self.assertIn("PAGING_SPACE_FLAG_RETIRING", seal)
        unmap = (ROOT / "kernel/mm/paging_unmap.asm").read_text()
        self.assertNotIn("PAGING_SPACE_FLAG_RETIRING", unmap)

    def test_retirement_bit_is_part_of_validated_space_flags(self):
        pair = SPACE_IMPL.split("paging_space_validate_pair:", 1)[1].split("paging_space_validate_ledger:", 1)[0]
        self.assertIn("PAGING_SPACE_FLAG_RETIRING", pair)
        self.assertIn("paging_global_mutation_lock", pair)
        self.assertIn("PAGING_SPACE_ERROR_RETIRING", (ROOT / "include/paging.inc").read_text())

    def test_space_lifecycle_requires_the_shared_global_mutation_lock(self):
        self.assertIn("EXTERN paging_global_mutation_lock", SPACE_IMPL)
        init = SPACE_IMPL.split("paging_space_init:", 1)[1].split("paging_space_validate_ledger:", 1)[0]
        pair = SPACE_IMPL.split("paging_space_validate_pair:", 1)[1].split("paging_space_checked_table_resolver:", 1)[0]
        self.assertIn("cmp [r13 + PAGING_SPACE_CONTEXT.serialization_lock], rdx", init)
        self.assertIn("cmp [rbp + PAGING_SPACE_CONTEXT.serialization_lock], rax", pair)

    def test_new_module_is_assembled_and_linked_into_both_kernels(self):
        self.assertIn('"$ROOT/kernel/mm/paging_root_set.asm"', BUILD)
        self.assertEqual(BUILD.count('"$BUILD/obj/kernel-paging-root-set.o"'), 3)


    def test_kernel_active_root_inventory_state_and_handoff_preflight(self):
        self.assertIn("PAGING_ROOT_FLAG_KERNEL_COVERED", ALIAS_ABI)
        self.assertIn("%define PAGING_ROOT_FLAG_MASK              0x3F", ALIAS_ABI)
        self.assertIn(".validate_active_kernel:", ASM)
        self.assertIn("PAGING_ROOT_FLAG_KERNEL_COVERED", ASM)
        self.assertIn("PAGING_ROOT_FLAG_KERNEL_COVERED", ALIAS)
        body = ASM.split("paging_root_set_prepare_kernel_activation:", 1)[1].split("paging_root_set_activate_kernel_root:", 1)[0]
        self.assertIn("call paging_root_set_validate_locked", body)
        self.assertIn("call paging_smp_mutations_allowed", body)
        self.assertIn("call paging_global_lock_try_acquire", body)
        self.assertIn("call paging_global_lock_release", body)
        self.assertIn("PAGING_FLAG_UEFI_IDENTITY_VALIDATED", body)
        self.assertIn("PAGING_FLAG_UEFI_IDENTITY_VALIDATED", ASM)
        self.assertIn("paging_validate_uefi_table_owner", body)
        self.assertIn("PAGING_FLAG_PCID", body)
        self.assertNotRegex(body.lower(), r"\bmov\s+cr3\s*,")
        self.assertNotIn("invlpg", body.lower())

    def test_bsp_only_active_root_switch_reloads_cr3_and_rebases_smp_state(self):
        self.assertIn("GLOBAL paging_root_set_switch_active_root", ASM)
        body = ASM.split("paging_root_set_switch_active_root:", 1)[1].split(
            "paging_root_set_register_inactive:", 1
        )[0]
        for token in (
            "call paging_global_lock_try_acquire",
            "call paging_root_set_validate_locked",
            "call paging_smp_mutations_allowed",
            "PAGING_SMP_INFO.online_count], 1",
            "PAGING_ROOT_FLAG_ACTIVE | PAGING_ROOT_FLAG_KERNEL_COVERED",
            "PAGING_SPACE_FLAG_EVER_ACTIVATED",
            "PAGING_SPACE_FLAG_TLB_FLUSH_REQUIRED",
            "mfence",
            "mov cr3, rax",
            "mov cr4, rcx",
            "call paging_smp_bsp_root_handoff",
            "call paging_global_lock_release",
        ):
            with self.subTest(token=token):
                self.assertIn(token, body)
        self.assertEqual(len(re.findall(r"\bmov\s+cr3\s*,", body)), 1)
        self.assertLess(body.index("mov cr3, rax"), body.index("call paging_smp_bsp_root_handoff"))
        self.assertLess(body.index("call paging_smp_bsp_root_handoff"), body.index("call paging_root_set_validate_locked", body.index("call paging_smp_bsp_root_handoff")))
        self.assertIn("jnz .switch_post_state", body)

    def test_test_suite_is_wired_to_exactly_one_group(self):
        self.assertEqual(MAKE.count("python3 tools/test_paging_root_set.py"), 1)
        self.assertIn("tools/test_paging_root_set.py", MAKE.split("check-audit:", 1)[1].split("check-boot:", 1)[0])


if __name__ == "__main__":
    unittest.main(verbosity=2)
