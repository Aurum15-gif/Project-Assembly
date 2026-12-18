#!/usr/bin/env python3
"""Reference-policy tests for the final address-space readiness gate.

These tests exercise a Python model of the policy. They do not execute NASM.
"""
from dataclasses import dataclass
import unittest


@dataclass
class State:
    build_sealed: bool = True
    direct_ok: bool = True
    boot_ok: bool = True
    ledger_registered: bool = True
    direct_allocator: int = 1
    boot_allocator: int = 1
    allocator_valid: bool = True
    free_pages: int = 90
    owned_pages: int = 10
    total_pages: int = 100
    allocator_generation: int = 42
    direct_generation: int = 41
    boot_generation: int = 42
    sealed_generation: int = 42
    candidate_root: int = 0x1000
    active_root: int = 0x9000
    pcid: int = 0
    tlb_flush_required: bool = True
    mapping_ledger_valid: bool = True
    page_table_ownership_valid: bool = True
    boot_mappings_valid: bool = True


def readiness_error(s: State) -> str | None:
    if not (s.build_sealed and s.direct_ok and s.boot_ok and s.ledger_registered):
        return "incomplete"
    if not s.allocator_valid or s.direct_allocator != s.boot_allocator:
        return "allocator"
    if s.free_pages + s.owned_pages != s.total_pages:
        return "allocator"
    if not s.allocator_generation or s.direct_generation > s.allocator_generation:
        return "allocator"
    if s.boot_generation > s.allocator_generation or s.sealed_generation != s.allocator_generation:
        return "stale"
    if not s.candidate_root or s.candidate_root == s.active_root:
        return "active-root"
    if s.pcid != 0 or not s.tlb_flush_required:
        return "tlb-policy"
    if not s.mapping_ledger_valid or not s.page_table_ownership_valid:
        return "ledger"
    if not s.boot_mappings_valid:
        return "verify"
    return None


class ActivationReadinessTests(unittest.TestCase):
    def test_complete_candidate_is_ready(self):
        self.assertIsNone(readiness_error(State()))

    def test_installer_allocator_mismatch_blocks_readiness(self):
        s = State(boot_allocator=2)
        self.assertEqual(readiness_error(s), "allocator")

    def test_allocator_generation_change_without_new_seal_blocks_readiness(self):
        s = State(allocator_generation=43)
        self.assertEqual(readiness_error(s), "stale")

    def test_boot_install_generation_may_precede_final_allocator_seal(self):
        s = State(allocator_generation=43, boot_generation=42, sealed_generation=43)
        self.assertIsNone(readiness_error(s))

    def test_boot_install_generation_cannot_exceed_final_allocator(self):
        s = State(allocator_generation=42, boot_generation=43, sealed_generation=42)
        self.assertEqual(readiness_error(s), "stale")

    def test_page_accounting_must_balance(self):
        s = State(owned_pages=11)
        self.assertEqual(readiness_error(s), "allocator")

    def test_candidate_must_not_be_active_root(self):
        s = State(active_root=0x1000)
        self.assertEqual(readiness_error(s), "active-root")

    def test_only_pcid_zero_is_supported(self):
        s = State(pcid=3)
        self.assertEqual(readiness_error(s), "tlb-policy")

    def test_tlb_flush_requirement_cannot_be_cleared(self):
        s = State(tlb_flush_required=False)
        self.assertEqual(readiness_error(s), "tlb-policy")

    def test_complete_ledger_and_owned_tables_are_required(self):
        s = State(mapping_ledger_valid=False)
        self.assertEqual(readiness_error(s), "ledger")
        s = State(page_table_ownership_valid=False)
        self.assertEqual(readiness_error(s), "ledger")

    def test_boot_rewalk_failure_blocks_readiness(self):
        s = State(boot_mappings_valid=False)
        self.assertEqual(readiness_error(s), "verify")

    def test_partial_build_cannot_be_ready(self):
        s = State(boot_ok=False)
        self.assertEqual(readiness_error(s), "incomplete")


if __name__ == "__main__":
    unittest.main(verbosity=2)
