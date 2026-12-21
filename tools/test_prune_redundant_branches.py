#!/usr/bin/env python3
"""Unit tests for fail-closed redundant-branch deletion decisions."""
from __future__ import annotations

import unittest

from prune_redundant_branches import CANDIDATE_PROOFS, deletion_decision


def branch(sha: str, protected: bool = False) -> dict:
    return {"protected": protected, "commit": {"sha": sha}}


class RedundantBranchDecisionTests(unittest.TestCase):
    def setUp(self) -> None:
        self.initial = branch("abc123")
        self.confirmation = branch("abc123")

    def decide(self, **overrides):
        values = {
            "name": "Aurum15-gif-patch-1",
            "initial": self.initial,
            "proof_verified": True,
            "proof_reason": "verified obsolete work",
            "open_pulls": [],
            "confirmation": self.confirmation,
        }
        values.update(overrides)
        return deletion_decision(**values)

    def test_only_audited_redundant_branches_are_allowlisted(self) -> None:
        self.assertEqual(
            set(CANDIDATE_PROOFS),
            {
                "Aurum15-gif-patch-1",
                "port-fstatat-syscalls",
                "port-newfstatat-syscalls",
                "port-syslog-syscall",
            },
        )
        self.assertNotIn("port-uefi-bootloader", CANDIDATE_PROOFS)
        self.assertTrue(self.decide()[0])

    def test_keeps_branch_without_a_verified_redundancy_proof(self) -> None:
        self.assertFalse(
            self.decide(proof_verified=False, proof_reason="proof failed")[0]
        )

    def test_keeps_branch_with_open_pull_request(self) -> None:
        self.assertFalse(self.decide(open_pulls=[{"number": 42}])[0])

    def test_keeps_protected_branch(self) -> None:
        self.assertFalse(self.decide(initial=branch("abc123", True))[0])

    def test_keeps_branch_that_moves_during_inspection(self) -> None:
        self.assertFalse(self.decide(confirmation=branch("def456"))[0])

    def test_keeps_unverifiable_branch_head(self) -> None:
        self.assertFalse(
            self.decide(initial={"protected": False, "commit": {}})[0]
        )

    def test_keeps_any_branch_outside_the_explicit_allowlist(self) -> None:
        self.assertFalse(self.decide(name="port-uefi-bootloader")[0])
        self.assertFalse(self.decide(name="main")[0])


if __name__ == "__main__":
    unittest.main()
