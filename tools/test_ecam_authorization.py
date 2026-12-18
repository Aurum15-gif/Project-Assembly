#!/usr/bin/env python3
"""Reference and source-contract tests for the ECAM authorization transaction."""
from __future__ import annotations

from dataclasses import dataclass, field
from pathlib import Path
import unittest

ROOT = Path(__file__).resolve().parents[1]
SOURCE = (ROOT / "kernel/bus/pcie_ecam_auth.asm").read_text(encoding="utf-8")
ABI = (ROOT / "include/pcie_ecam_auth.inc").read_text(encoding="utf-8")
BUILD = (ROOT / "build.sh").read_text(encoding="utf-8")
MAKEFILE = (ROOT / "Makefile").read_text(encoding="utf-8")
STARTUP = (ROOT / "kernel/entry.asm").read_text(encoding="utf-8")

PAGE = 0x1000
U64_MAX = (1 << 64) - 1
OK = 0
INVALID = 1
UC = 2
OWNERSHIP = 3
ALIAS = 4
CLAIM_BASE = 16
GUARD_END = 24
GUARD_BEGIN = 1
GUARD_RELEASE = 2


@dataclass
class ClaimRegistry:
    claims: list[tuple[int, int, int]] = field(default_factory=list)
    fail_status: int = 0

    def claim(self, base: int, length: int, owner: int) -> int:
        if self.fail_status:
            return self.fail_status
        end = base + length
        for old_base, old_end, _old_owner in self.claims:
            if base < old_end and end > old_base:
                return 2  # MMIO_REGISTRY_STATUS_CONFLICT
        self.claims.append((base, end, owner))
        return 0


@dataclass
class Guard:
    begin_ok: bool = True
    end_ok: bool = True
    calls: list[int] = field(default_factory=list)
    held: bool = False

    def __call__(self, operation: int, _base: int, _length: int) -> bool:
        self.calls.append(operation)
        if operation == GUARD_BEGIN:
            if not self.begin_ok or self.held:
                return False
            self.held = True
            return True
        if operation == GUARD_RELEASE:
            if not self.held:
                return False
            if not self.end_ok:
                return False
            self.held = False
            return True
        return False


def authorize_resource(
    *,
    valid_context: bool = True,
    width_and_uc_ok: bool = True,
    ownership_ok: bool = True,
    alias_guard: Guard | None = None,
    registry: ClaimRegistry | None = None,
    base: int = 0xE0000000,
    length: int = 0x10000000,
    owner: int = 1,
) -> tuple[int, bool]:
    """Executable transaction model; it does not execute the NASM routine."""
    guard = alias_guard if alias_guard is not None else Guard()
    claims = registry if registry is not None else ClaimRegistry()
    if not valid_context or base <= 0 or length <= 0 or owner <= 0:
        return INVALID, False
    if base % PAGE or length % PAGE or base + length > U64_MAX:
        return INVALID, False
    if not width_and_uc_ok:
        return UC, False
    if not ownership_ok:
        return OWNERSHIP, False
    if not guard(GUARD_BEGIN, base, length):
        return ALIAS, False
    claim_status = claims.claim(base, length, owner)
    released = guard(GUARD_RELEASE, base, length)
    if not released:
        # Fail closed: any claim already installed remains active for recovery.
        return GUARD_END, claim_status == 0
    if claim_status:
        return CLAIM_BASE + claim_status, False
    return OK, True


class EcamAuthorizationReferenceTests(unittest.TestCase):
    def test_success_claims_exact_interval_and_releases_alias_guard(self) -> None:
        guard = Guard()
        registry = ClaimRegistry()
        status, claimed = authorize_resource(alias_guard=guard, registry=registry)
        self.assertEqual(status, OK)
        self.assertTrue(claimed)
        self.assertEqual(registry.claims, [(0xE0000000, 0xF0000000, 1)])
        self.assertEqual(guard.calls, [GUARD_BEGIN, GUARD_RELEASE])
        self.assertFalse(guard.held)

    def test_context_failure_stops_before_preflight_and_guard(self) -> None:
        guard = Guard()
        status, claimed = authorize_resource(valid_context=False, alias_guard=guard)
        self.assertEqual((status, claimed), (INVALID, False))
        self.assertEqual(guard.calls, [])

    def test_zero_owner_is_rejected(self) -> None:
        self.assertEqual(authorize_resource(owner=0)[0], INVALID)

    def test_zero_base_is_rejected(self) -> None:
        self.assertEqual(authorize_resource(base=0)[0], INVALID)

    def test_unaligned_base_is_rejected(self) -> None:
        self.assertEqual(authorize_resource(base=0xE0000001)[0], INVALID)

    def test_unaligned_length_is_rejected(self) -> None:
        self.assertEqual(authorize_resource(length=0x1001)[0], INVALID)

    def test_empty_interval_is_rejected(self) -> None:
        self.assertEqual(authorize_resource(length=0)[0], INVALID)

    def test_wrapping_interval_is_rejected(self) -> None:
        self.assertEqual(authorize_resource(base=U64_MAX - 0xFFF, length=0x2000)[0], INVALID)

    def test_width_or_uc_failure_prevents_ownership_claim(self) -> None:
        guard = Guard()
        registry = ClaimRegistry()
        status, claimed = authorize_resource(width_and_uc_ok=False, alias_guard=guard, registry=registry)
        self.assertEqual((status, claimed), (UC, False))
        self.assertEqual(guard.calls, [])
        self.assertEqual(registry.claims, [])

    def test_uefi_ownership_failure_prevents_alias_guard(self) -> None:
        guard = Guard()
        registry = ClaimRegistry()
        status, claimed = authorize_resource(ownership_ok=False, alias_guard=guard, registry=registry)
        self.assertEqual((status, claimed), (OWNERSHIP, False))
        self.assertEqual(guard.calls, [])
        self.assertEqual(registry.claims, [])

    def test_alias_guard_must_prove_no_existing_aliases(self) -> None:
        guard = Guard(begin_ok=False)
        registry = ClaimRegistry()
        status, claimed = authorize_resource(alias_guard=guard, registry=registry)
        self.assertEqual((status, claimed), (ALIAS, False))
        self.assertEqual(guard.calls, [GUARD_BEGIN])
        self.assertEqual(registry.claims, [])

    def test_registry_conflict_is_reported_and_guard_is_released(self) -> None:
        guard = Guard()
        registry = ClaimRegistry(claims=[(0xE0000000, 0xE0010000, 9)])
        status, claimed = authorize_resource(alias_guard=guard, registry=registry)
        self.assertEqual((status, claimed), (CLAIM_BASE + 2, False))
        self.assertEqual(guard.calls, [GUARD_BEGIN, GUARD_RELEASE])
        self.assertFalse(guard.held)

    def test_registry_capacity_failure_is_reported(self) -> None:
        guard = Guard()
        registry = ClaimRegistry(fail_status=3)
        status, claimed = authorize_resource(alias_guard=guard, registry=registry)
        self.assertEqual((status, claimed), (CLAIM_BASE + 3, False))
        self.assertFalse(guard.held)

    def test_registry_corruption_failure_is_reported(self) -> None:
        guard = Guard()
        registry = ClaimRegistry(fail_status=4)
        status, claimed = authorize_resource(alias_guard=guard, registry=registry)
        self.assertEqual((status, claimed), (CLAIM_BASE + 4, False))
        self.assertFalse(guard.held)

    def test_guard_release_failure_preserves_successful_claim_fail_closed(self) -> None:
        guard = Guard(end_ok=False)
        registry = ClaimRegistry()
        status, claimed = authorize_resource(alias_guard=guard, registry=registry)
        self.assertEqual((status, claimed), (GUARD_END, True))
        self.assertEqual(len(registry.claims), 1)
        self.assertTrue(guard.held)

    def test_existing_adjacent_claim_does_not_conflict(self) -> None:
        guard = Guard()
        registry = ClaimRegistry(claims=[(0xD0000000, 0xE0000000, 5)])
        status, claimed = authorize_resource(alias_guard=guard, registry=registry)
        self.assertEqual((status, claimed), (OK, True))

    def test_existing_overlapping_claim_conflicts(self) -> None:
        registry = ClaimRegistry(claims=[(0xE0000000, 0xE0100000, 5)])
        status, claimed = authorize_resource(registry=registry)
        self.assertEqual((status, claimed), (CLAIM_BASE + 2, False))

    def test_guard_order_is_begin_claim_end(self) -> None:
        source = SOURCE
        begin = source.index("mov rdi, PCIE_ECAM_ALIAS_GUARD_BEGIN")
        claim = source.index("call mmio_registry_claim")
        end = source.index("mov rdi, PCIE_ECAM_ALIAS_GUARD_END")
        self.assertLess(begin, claim)
        self.assertLess(claim, end)

    def test_preflights_precede_guard_and_claim(self) -> None:
        uc = SOURCE.index("call pcie_ecam_validate_uc_aperture")
        ownership = SOURCE.index("call pcie_ecam_validate_resource_ownership")
        begin = SOURCE.index("mov rdi, PCIE_ECAM_ALIAS_GUARD_BEGIN")
        self.assertLess(uc, ownership)
        self.assertLess(ownership, begin)

    def test_auth_context_abi_size_and_callback_contract_are_documented(self) -> None:
        self.assertIn("struc PCIE_ECAM_AUTH_CONTEXT", ABI)
        self.assertIn("PCIE_ECAM_AUTH_CONTEXT_size != 80", ABI)
        self.assertIn("PCIE_ECAM_ALIAS_GUARD_BEGIN", ABI)
        self.assertIn("global page-table mutation lock", ABI)
        self.assertIn("consult the MMIO registry", ABI)

    def test_authorizer_does_not_install_mappings_or_access_pci(self) -> None:
        lowered = SOURCE.lower()
        for forbidden in ("paging_commit_map", "paging_space_register_verified", "pci_read", "pci_write", "wrmsr", "mov cr3"):
            self.assertNotIn(forbidden, lowered)

    def test_authorizer_is_not_called_from_startup(self) -> None:
        self.assertNotIn("pcie_ecam_authorize_resource", STARTUP)

    def test_build_manifest_links_authorizer_in_both_kernel_outputs(self) -> None:
        self.assertIn('"$ROOT/kernel/bus/pcie_ecam_auth.asm"', BUILD)
        self.assertIn('"$BUILD/obj/kernel-pcie-ecam-auth.o"', BUILD)
        self.assertGreaterEqual(BUILD.count('"$BUILD/obj/kernel-pcie-ecam-auth.o"'), 2)

    def test_firmware_validation_runs_this_suite(self) -> None:
        self.assertIn("python3 tools/test_ecam_authorization.py", MAKEFILE)
        self.assertIn("tools/test_ecam_authorization.py", MAKEFILE)


if __name__ == "__main__":
    unittest.main(verbosity=2)
