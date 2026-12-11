#!/usr/bin/env python3
"""Reference and source-contract tests for registry-gated page-table mapping."""
from __future__ import annotations

from dataclasses import dataclass
from pathlib import Path
import unittest

ROOT = Path(__file__).resolve().parents[1]
REGISTRY_ASM = (ROOT / "kernel/mm/mmio_registry.asm").read_text(encoding="utf-8")
POLICY_ASM = (ROOT / "kernel/mm/paging_map_policy.asm").read_text(encoding="utf-8")
COMMIT_ASM = (ROOT / "kernel/mm/paging_commit.asm").read_text(encoding="utf-8")
FULL_ASM = (ROOT / "kernel/mm/paging_commit_full.asm").read_text(encoding="utf-8")
ALIAS_ASM = (ROOT / "kernel/mm/paging_alias_guard.asm").read_text(encoding="utf-8")
AUTH_ASM = (ROOT / "kernel/bus/pcie_ecam_auth.asm").read_text(encoding="utf-8")
DIRECT_MAP_ASM = (ROOT / "kernel/mm/direct_map_install.asm").read_text(encoding="utf-8")
BOOT_MAP_ASM = (ROOT / "kernel/mm/boot_map.asm").read_text(encoding="utf-8")
PAGING_ABI = (ROOT / "include/paging.inc").read_text(encoding="utf-8")
REGISTRY_ABI = (ROOT / "include/mmio_registry.inc").read_text(encoding="utf-8")
BUILD = (ROOT / "build.sh").read_text(encoding="utf-8")
MAKEFILE = (ROOT / "Makefile").read_text(encoding="utf-8")

U64_LIMIT = 1 << 64
PAGE = 0x1000
LARGE_2M = 1 << 21
WRITE, USER, NX, LARGE, PWT, PCD = 1, 2, 4, 8, 16, 32
CACHE_MASK = PWT | PCD
FLAG_MASK = WRITE | USER | NX | LARGE | PWT | PCD
OK, INVALID, CONFLICT, CORRUPT, STALE, POLICY = (0, 1, 2, 4, 6, 7)


@dataclass(frozen=True)
class Handle:
    slot: int
    generation: int
    owner: int


@dataclass
class Resource:
    base: int
    length: int
    owner: int
    generation: int
    active: bool = True


class RegistryModel:
    """Fail-closed model of the assembly's map authorization decision."""

    def __init__(self, resources: list[Resource] | None = None, valid: bool = True):
        self.resources = list(resources or [])
        self.valid = valid

    def authorize(self, base: int, length: int, flags: int,
                  handle: Handle | None, physical_address_bits: int = 52,
                  inherited_framebuffer: bool = False,
                  live_uc_verified: bool = True,
                  live_wb_verified: bool = True) -> int:
        if (not self.valid or not isinstance(base, int) or not isinstance(length, int)
                or base <= 0 or length <= 0 or base % PAGE or length % PAGE
                or base >= U64_LIMIT or length >= U64_LIMIT
                or base + length >= U64_LIMIT or flags & ~FLAG_MASK):
            return INVALID if self.valid else CORRUPT
        end = base + length
        if not 32 <= physical_address_bits <= 52 or end > (1 << physical_address_bits):
            return INVALID
        if handle is None:
            if flags & CACHE_MASK:
                # The sole unclaimed UC mapping is the inherited GOP
                # framebuffer, tied to boot_map's exact validator/owner.
                if (flags != (WRITE | NX | PWT | PCD)
                        or not inherited_framebuffer or not live_uc_verified):
                    return POLICY
            elif not live_wb_verified:
                return POLICY
            for entry in self.resources:
                if entry.active and base < entry.base + entry.length and end > entry.base:
                    return CONFLICT
            return OK

        if ((flags & CACHE_MASK) != CACHE_MASK or not flags & NX or flags & USER
                or not live_uc_verified):
            return POLICY
        if (not isinstance(handle, Handle) or handle.slot < 0
                or handle.slot >= len(self.resources) or handle.generation <= 0
                or handle.owner <= 0):
            return STALE
        resource = self.resources[handle.slot]
        if (not resource.active or handle.generation != resource.generation
                or handle.owner != resource.owner):
            return STALE
        if base < resource.base or end > resource.base + resource.length:
            return CONFLICT
        for index, other in enumerate(self.resources):
            if index == handle.slot or not other.active:
                continue
            if base < other.base + other.length and end > other.base:
                return CONFLICT
        return OK


class MappingPolicyReferenceTests(unittest.TestCase):
    def setUp(self) -> None:
        self.resource = Resource(0xE0000000, 0x200000, 17, 9)
        self.handle = Handle(0, 9, 17)
        self.registry = RegistryModel([self.resource])

    def test_normal_wb_mapping_without_claim_is_allowed(self) -> None:
        self.assertEqual(self.registry.authorize(0x200000, PAGE, WRITE | NX, None), OK)

    def test_normal_mapping_with_no_flags_is_allowed(self) -> None:
        self.assertEqual(self.registry.authorize(0x300000, PAGE, 0, None), OK)

    def test_normal_wb_mapping_requires_live_effective_wb_proof(self) -> None:
        self.assertEqual(self.registry.authorize(0x300000, PAGE, WRITE | NX, None,
                                                 live_wb_verified=False), POLICY)

    def test_inherited_framebuffer_uc_requires_exact_boot_map_proof(self) -> None:
        flags = WRITE | NX | PWT | PCD
        self.assertEqual(self.registry.authorize(0xD0000000, PAGE, flags, None,
                                                 inherited_framebuffer=True,
                                                 live_uc_verified=True), OK)

    def test_unclaimed_uc_mapping_without_framebuffer_identity_is_rejected(self) -> None:
        flags = WRITE | NX | PWT | PCD
        self.assertEqual(self.registry.authorize(0xD0000000, PAGE, flags, None,
                                                 live_uc_verified=True), POLICY)

    def test_unclaimed_uc_mapping_requires_live_cache_proof(self) -> None:
        flags = WRITE | NX | PWT | PCD
        self.assertEqual(self.registry.authorize(0xD0000000, PAGE, flags, None,
                                                 inherited_framebuffer=True,
                                                 live_uc_verified=False), POLICY)

    def test_unclaimed_uc_mapping_requires_exact_write_nx_supervisor_flags(self) -> None:
        self.assertEqual(self.registry.authorize(0xD0000000, PAGE, NX | PWT | PCD, None,
                                                 inherited_framebuffer=True,
                                                 live_uc_verified=True), POLICY)

    def test_inherited_framebuffer_exception_still_rejects_claim_overlap(self) -> None:
        flags = WRITE | NX | PWT | PCD
        self.assertEqual(self.registry.authorize(0xE0001000, PAGE, flags, None,
                                                 inherited_framebuffer=True,
                                                 live_uc_verified=True), CONFLICT)

    def test_unhandled_mapping_cannot_intersect_claim(self) -> None:
        self.assertEqual(self.registry.authorize(0xE0001000, PAGE, NX, None), CONFLICT)

    def test_adjacent_unhandled_mapping_does_not_conflict(self) -> None:
        self.assertEqual(self.registry.authorize(0xE0200000, PAGE, NX, None), OK)

    def test_resource_mapping_with_uc_nx_supervisor_is_allowed(self) -> None:
        self.assertEqual(self.registry.authorize(0xE0001000, PAGE, NX | PWT | PCD, self.handle), OK)

    def test_resource_mapping_requires_live_uc_proof(self) -> None:
        self.assertEqual(self.registry.authorize(0xE0001000, PAGE, NX | PWT | PCD,
                                                 self.handle, live_uc_verified=False), POLICY)

    def test_resource_mapping_requires_both_cache_bits(self) -> None:
        self.assertEqual(self.registry.authorize(0xE0001000, PAGE, NX | PWT, self.handle), POLICY)

    def test_resource_mapping_rejects_write_back(self) -> None:
        self.assertEqual(self.registry.authorize(0xE0001000, PAGE, NX, self.handle), POLICY)

    def test_resource_mapping_must_be_nx(self) -> None:
        self.assertEqual(self.registry.authorize(0xE0001000, PAGE, PWT | PCD, self.handle), POLICY)

    def test_resource_mapping_must_be_supervisor(self) -> None:
        self.assertEqual(self.registry.authorize(0xE0001000, PAGE, NX | PWT | PCD | USER, self.handle), POLICY)

    def test_resource_mapping_must_fit_inside_exact_claim(self) -> None:
        self.assertEqual(self.registry.authorize(0xDFFFF000, PAGE, NX | PWT | PCD, self.handle), CONFLICT)
        self.assertEqual(self.registry.authorize(0xE0200000, PAGE, NX | PWT | PCD, self.handle), CONFLICT)

    def test_stale_generation_is_rejected(self) -> None:
        stale = Handle(0, 8, 17)
        self.assertEqual(self.registry.authorize(0xE0001000, PAGE, NX | PWT | PCD, stale), STALE)

    def test_forged_owner_is_rejected(self) -> None:
        forged = Handle(0, 9, 18)
        self.assertEqual(self.registry.authorize(0xE0001000, PAGE, NX | PWT | PCD, forged), STALE)

    def test_claimed_overlap_cannot_be_reached_through_another_handle(self) -> None:
        second = Resource(0xE0300000, 0x100000, 18, 10)
        registry = RegistryModel([self.resource, second])
        self.assertEqual(registry.authorize(0xE0000000, 0x200000, NX | PWT | PCD, self.handle), OK)
        self.assertEqual(registry.authorize(0xE0000000, 0x400000, NX | PWT | PCD, self.handle), CONFLICT)

    def test_unaligned_or_empty_interval_is_rejected(self) -> None:
        self.assertEqual(self.registry.authorize(0xE0000001, PAGE, NX, None), INVALID)
        self.assertEqual(self.registry.authorize(0xE0000000, 0, NX, None), INVALID)

    def test_nonwrapping_end_is_required(self) -> None:
        self.assertEqual(self.registry.authorize(U64_LIMIT - PAGE, PAGE, NX, None), INVALID)

    def test_unknown_mapping_flags_are_rejected(self) -> None:
        self.assertEqual(self.registry.authorize(0x400000, PAGE, 1 << 12, None), INVALID)

    def test_corrupted_registry_fails_closed(self) -> None:
        registry = RegistryModel([self.resource], valid=False)
        self.assertEqual(registry.authorize(0x400000, PAGE, NX, None), CORRUPT)

    def test_full_leaf_interval_must_fit_maxphyaddr(self) -> None:
        limit = 1 << 36
        self.assertEqual(self.registry.authorize(limit - PAGE, PAGE, NX, None, 36), OK)
        self.assertEqual(self.registry.authorize(limit - PAGE, 2 * PAGE, NX, None, 36), INVALID)

    def test_implausible_physical_address_width_is_rejected(self) -> None:
        self.assertEqual(self.registry.authorize(0x400000, PAGE, NX, None, 63), INVALID)

    def test_2m_resource_range_is_contained_and_uc(self) -> None:
        self.assertEqual(self.registry.authorize(0xE0000000, LARGE_2M, NX | LARGE | PWT | PCD, self.handle), OK)

    def test_2m_resource_range_crossing_claim_is_rejected(self) -> None:
        self.assertEqual(self.registry.authorize(0xE0000000, LARGE_2M * 2, NX | LARGE | PWT | PCD, self.handle), CONFLICT)

    def test_inactive_record_does_not_conflict(self) -> None:
        inactive = Resource(0x500000, PAGE, 3, 4, active=False)
        self.assertEqual(RegistryModel([inactive]).authorize(0x500000, PAGE, NX, None), OK)

    def test_cache_policy_verification_selects_uc_or_wb_by_path(self) -> None:
        source = POLICY_ASM
        self.assertIn("test r13, r13", source)
        self.assertIn("call cache_policy_range_is_uc", source)
        self.assertIn("call cache_policy_range_is_wb", source)
        self.assertIn("cmp dword [rsp + 32], 1\n    jne .verify_write_back", source)


class MappingPolicySourceContractTests(unittest.TestCase):
    def test_claim_and_release_check_interrupt_state_before_spinning(self) -> None:
        claim = REGISTRY_ASM[REGISTRY_ASM.index("mmio_registry_claim:"):REGISTRY_ASM.index("; Release requires")]
        release = REGISTRY_ASM[REGISTRY_ASM.index("mmio_registry_release:"):REGISTRY_ASM.index("mmio_registry_authorize_mapping:")]
        self.assertLess(claim.index("test rax, 0x200"), claim.index(".claim_lock_retry:"))
        self.assertLess(release.index("test rax, 0x200"), release.index(".release_lock_retry:"))
        self.assertIn("MMIO_REGISTRY_STATUS_LOCK", claim)
        self.assertIn("MMIO_REGISTRY_STATUS_LOCK", release)

    def test_registry_mapping_api_checks_global_lock_and_inner_ledger(self) -> None:
        for token in ("GLOBAL mmio_registry_authorize_mapping",
                      "paging_global_mutation_lock", "call mmio_registry_validate_locked",
                      "MMIO_REGISTRY_STATUS_LOCK", "PAGING_MAP_FLAG_NX",
                      "PAGING_MAP_FLAG_CACHE_MASK", "MMIO_REGISTRY_STATUS_STALE"):
            self.assertIn(token, REGISTRY_ASM)
        self.assertIn("CACHE_POLICY_INFO_size", REGISTRY_ASM)
        self.assertIn("cmp qword [rsp + 16], 0", REGISTRY_ASM)
        self.assertIn("Re-read IA32_PAT at commit time", (ROOT / "kernel/mm/cache_policy.asm").read_text(encoding="utf-8"))

    def test_map_policy_checks_maxphyaddr_and_live_uc(self) -> None:
        for token in ("physical_address_bits", "PAGING_FLAG_VALID", "call mmio_registry_authorize_mapping",
                      "call cache_policy_range_is_uc", "call cache_policy_range_is_wb",
                      "PAGING_ERROR_COMMIT_POLICY"):
            self.assertIn(token, POLICY_ASM)
        self.assertIn("cmp [rsp + 8], rax", POLICY_ASM)

    def test_simple_commit_calls_policy_before_leaf_store(self) -> None:
        self.assertIn("call paging_mapping_policy_validate", COMMIT_ASM)
        self.assertLess(COMMIT_ASM.index("call paging_mapping_policy_validate"),
                        COMMIT_ASM.index("mov [rdx], rax"))

    def test_full_commit_calls_policy_before_publishing_links(self) -> None:
        self.assertIn("call paging_mapping_policy_validate", FULL_ASM)
        self.assertLess(FULL_ASM.index("call paging_mapping_policy_validate"),
                        FULL_ASM.index(".full_publish_links:"))

    def test_claim_and_release_require_exact_active_alias_guard(self) -> None:
        self.assertIn("call paging_alias_guard_held_for_range", REGISTRY_ASM)
        self.assertIn("GLOBAL paging_alias_guard_held_for_range", ALIAS_ASM)
        # The global mutation lock is owner-aware under SMP: a set lock word
        # is not sufficient proof that this CPU owns the critical section.
        self.assertIn("call paging_global_lock_is_owned", ALIAS_ASM)
        self.assertNotIn("cmp qword [rel paging_global_mutation_lock], 1", ALIAS_ASM)
        self.assertIn("paging_alias_guard_active", ALIAS_ASM)

    def test_ecam_authorizer_uses_the_concrete_alias_guard(self) -> None:
        self.assertIn("EXTERN paging_alias_guard_callback", AUTH_ASM)
        self.assertIn("lea rax, [rel paging_alias_guard_callback]", AUTH_ASM)

    def test_boot_and_direct_map_require_registry_context(self) -> None:
        for text in (DIRECT_MAP_ASM, BOOT_MAP_ASM):
            self.assertIn("PAGING_COMMIT_CONTEXT.mmio_registry", text)
            self.assertIn("PAGING_COMMIT_CONTEXT.mmio_handle", text)
            self.assertIn("PAGING_COMMIT_CONTEXT.cache_policy", text)

    def test_commit_context_extension_is_abi_locked(self) -> None:
        self.assertIn("PAGING_COMMIT_CONTEXT_size != 104", PAGING_ABI)
        for token in (".mmio_registry:", ".mmio_handle:", ".cache_policy:", ".reserved2:"):
            self.assertIn(token, PAGING_ABI)

    def test_inherited_framebuffer_uc_exception_is_narrowly_bound(self) -> None:
        for token in (
            "PAGING_POLICY_BOOT_MAP_OWNER_FRAMEBUFFER 0x46524246",
            "boot_map_target_validate",
            "PAGING_MAP_FLAG_WRITE | PAGING_MAP_FLAG_NX | PAGING_MAP_FLAG_PWT | PAGING_MAP_FLAG_PCD",
            "PAGING_EDIT_CONTEXT.target_cookie",
            "call cache_policy_range_is_uc",
        ):
            self.assertIn(token, POLICY_ASM)
        self.assertIn(".map_without_handle:", REGISTRY_ASM)
        self.assertIn("cmp qword [rsp + 16], 0", REGISTRY_ASM)

    def test_handle_and_cache_records_are_checked_for_overlap(self) -> None:
        self.assertIn("cmp r14, rdx\n    jae .cache_handle_disjoint", POLICY_ASM)
        self.assertIn("cmp rax, r13\n    jbe .cache_handle_disjoint", POLICY_ASM)

    def test_module_is_linked_into_both_kernel_outputs(self) -> None:
        self.assertIn("kernel/mm/paging_map_policy.asm", BUILD)
        self.assertEqual(BUILD.count('"$BUILD/obj/kernel-paging-map-policy.o"'), 3)  # assemble output + two kernel links

    def test_test_is_part_of_repository_validation(self) -> None:
        self.assertIn("tools/test_mmio_mapping_policy.py", MAKEFILE)
        self.assertIn("tools/test_mmio_mapping_policy.py", MAKEFILE.split("py_compile", 1)[1])


if __name__ == "__main__":
    unittest.main(verbosity=2)
