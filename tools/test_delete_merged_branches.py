#!/usr/bin/env python3
"""Behavior tests for merged-branch cleanup through the GitHub REST API."""
from __future__ import annotations

import json
import unittest
from pathlib import Path
import sys

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / ".github" / "scripts"))

from delete_merged_branches import delete_merged_branches


class FakeResponse:
    def __init__(self, payload):
        self.payload = json.dumps(payload).encode("utf-8")

    def __enter__(self):
        return self

    def __exit__(self, *_args):
        return False

    def read(self):
        return self.payload


class QueueOpener:
    def __init__(self, *payloads):
        self.payloads = list(payloads)
        self.requests = []

    def __call__(self, request, timeout):
        self.requests.append((request, timeout))
        if not self.payloads:
            raise AssertionError("Unexpected GitHub API request")
        return FakeResponse(self.payloads.pop(0))


class DeleteMergedBranchesTests(unittest.TestCase):
    def test_only_closed_pr_and_fully_merged_branches_are_deleted(self):
        branches = [
            {"name": "main"},
            {"name": "squashed", "protected": False},
            {"name": "open-pr"},
            {"name": "unmerged-work"},
            {"name": "closed-unmerged"},
            {"name": "no-new-commits"},
            {"name": "protected", "protected": True},
        ]
        closed = [{"state": "closed", "merged_at": "2026-12-18T00:00:00Z"}]
        opener = QueueOpener(
            branches,
            closed, {},
            [{"state": "open", "merged_at": None}],
            [],
            {"ahead_by": 3},
            closed, {},
            [],
            {"ahead_by": 0}, {},
        )

        deleted = delete_merged_branches("owner/repo", "token", opener=opener)

        self.assertEqual(deleted, ["squashed", "closed-unmerged", "no-new-commits"])
        deletes = [request.full_url for request, _ in opener.requests if request.get_method() == "DELETE"]
        self.assertEqual(
            deletes,
            [
                "https://api.github.com/repos/owner/repo/git/refs/heads/squashed",
                "https://api.github.com/repos/owner/repo/git/refs/heads/closed-unmerged",
                "https://api.github.com/repos/owner/repo/git/refs/heads/no-new-commits",
            ],
        )
        self.assertEqual(opener.payloads, [])

    def test_slash_branch_names_are_encoded_for_pull_filter_and_preserved_for_ref_delete(self):
        opener = QueueOpener(
            [{"name": "release/branches"}],
            [{"state": "closed", "merged_at": "2026-12-18T00:00:00Z"}],
            {},
        )
        self.assertEqual(
            delete_merged_branches("owner/repo", "token", opener=opener),
            ["release/branches"],
        )
        self.assertIn("head=owner:release%2Fbranches", opener.requests[1][0].full_url)
        self.assertTrue(
            opener.requests[2][0].full_url.endswith(
                "/git/refs/heads/release/branches"
            )
        )

    def test_pr_less_branch_is_deleted_only_when_main_contains_its_commits(self):
        opener = QueueOpener(
            [{"name": "ahead"}, {"name": "contained"}],
            [], {"ahead_by": 1},
            [], {"ahead_by": 0}, {},
        )
        self.assertEqual(
            delete_merged_branches("owner/repo", "token", opener=opener),
            ["contained"],
        )

    def test_branch_listing_is_paginated(self):
        first_page = [{"name": f"branch-{index}"} for index in range(100)]
        second_page = [{"name": "main"}]
        payloads = [first_page, second_page]
        payloads.extend([[], {"ahead_by": 0}, {}] * 100)
        opener = QueueOpener(*payloads)
        deleted = delete_merged_branches("owner/repo", "token", opener=opener)
        self.assertEqual(len(deleted), 100)
        self.assertIn("page=2", opener.requests[1][0].full_url)

    def test_rejects_repository_names_without_owner(self):
        with self.assertRaisesRegex(ValueError, "owner/name"):
            delete_merged_branches("not-a-repo", "token", opener=QueueOpener())


if __name__ == "__main__":
    unittest.main(verbosity=2)
