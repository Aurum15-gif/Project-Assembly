#!/usr/bin/env python3
"""Unit tests for fail-closed redundant-branch deletion decisions."""
from __future__ import annotations

import unittest
from unittest import mock

from prune_redundant_branches import CANDIDATE_PROOFS, deletion_decision, prove_redundancy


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
                "xhci-pci-discovery",
            },
        )
        self.assertNotIn("port-uefi-bootloader", CANDIDATE_PROOFS)
        self.assertTrue(self.decide()[0])

    @mock.patch("prune_redundant_branches.request_json")
    def test_merged_ancestor_proof_accepts_only_a_branch_with_no_unique_commits(self, request) -> None:
        request.return_value = {"ahead_by": 0, "behind_by": 1}
        verified, reason = prove_redundancy(
            "token", "xhci-pci-discovery", self.initial
        )
        self.assertTrue(verified)
        self.assertIn("already reachable from main", reason)
        request.assert_called_once_with(
            "token", "/compare/main...xhci-pci-discovery"
        )

        request.reset_mock()
        request.return_value = {"ahead_by": 1, "behind_by": 1}
        verified, reason = prove_redundancy(
            "token", "xhci-pci-discovery", self.initial
        )
        self.assertFalse(verified)
        self.assertIn("not reachable from main", reason)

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
