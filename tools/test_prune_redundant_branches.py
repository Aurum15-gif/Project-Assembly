#!/usr/bin/env python3
"""Unit tests for fail-closed redundant-branch deletion decisions."""
from __future__ import annotations

import unittest

from prune_redundant_branches import CANDIDATE_BRANCHES, deletion_decision


def branch(sha: str, protected: bool = False) -> dict:
    return {"protected": protected, "commit": {"sha": sha}}


class RedundantBranchDecisionTests(unittest.TestCase):
    def setUp(self) -> None:
        self.initial = branch("abc123")
        self.confirmation = branch("abc123")
        self.comparison = {"ahead_by": 0}

    def decide(self, **overrides):
        values = {
            "name": "port-console-ioctl",
            "initial": self.initial,
            "comparison": self.comparison,
            "open_pulls": [],
            "confirmation": self.confirmation,
        }
        values.update(overrides)
        return deletion_decision(**values)

    def test_only_allowlisted_redundant_branch_is_eligible(self) -> None:
        self.assertIn("port-console-ioctl", CANDIDATE_BRANCHES)
        self.assertIn("port-xattr-syscalls", CANDIDATE_BRANCHES)
        self.assertEqual(self.decide(), (
            True,
            "unprotected, no open PR, no unique commits, unchanged head",
        ))
        self.assertFalse(self.decide(name="port-uefi-bootloader")[0])

    def test_keeps_branch_with_unique_commits(self) -> None:
        self.assertFalse(self.decide(comparison={"ahead_by": 1})[0])

    def test_keeps_branch_with_open_pull_request(self) -> None:
        self.assertFalse(self.decide(open_pulls=[{"number": 42}])[0])

    def test_keeps_protected_branch(self) -> None:
        self.assertFalse(self.decide(initial=branch("abc123", True))[0])

    def test_keeps_branch_that_moves_during_inspection(self) -> None:
        self.assertFalse(
            self.decide(confirmation=branch("def456"))[0]
        )

    def test_keeps_unverifiable_branch_head(self) -> None:
        self.assertFalse(
            self.decide(initial={"protected": False, "commit": {}})[0]
        )


if __name__ == "__main__":
    unittest.main()
