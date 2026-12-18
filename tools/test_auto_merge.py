#!/usr/bin/env python3
"""Behavior tests for the GitHub-hosted runner's GitHub REST auto-merge helper."""
from __future__ import annotations

import json
import unittest
from pathlib import Path
import sys

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / ".github" / "scripts"))

from auto_merge import merge_passing_pull_request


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


def formal_check(*, status="completed", conclusion="success", check_id=1):
    return {
        "check_runs": [{
            "id": check_id,
            "name": "Machine-checked Lean proofs and axiom audit",
            "status": status,
            "conclusion": conclusion,
        }]
    }


def pull_request(*, draft=False, head_sha="abc123", labels=()):
    return {
        "number": 42,
        "state": "open",
        "draft": draft,
        "head": {"sha": head_sha},
        "base": {"ref": "main"},
        "labels": [{"name": label} for label in labels],
    }


class AutoMergeTests(unittest.TestCase):
    def test_exact_validated_head_is_squash_merged_through_rest_api(self):
        opener = QueueOpener([pull_request()], formal_check(), {"merged": True})
        result = merge_passing_pull_request(
            "owner/repo", "abc123", "token-value",
            api_url="https://api.example.test", opener=opener,
        )
        self.assertEqual(result, "merged")
        self.assertEqual(len(opener.requests), 3)
        lookup, proof, merge = (item[0] for item in opener.requests)
        self.assertEqual(lookup.get_method(), "GET")
        self.assertIn("/commits/abc123/pulls", lookup.full_url)
        self.assertEqual(proof.get_method(), "GET")
        self.assertIn("/commits/abc123/check-runs", proof.full_url)
        self.assertEqual(merge.get_method(), "PUT")
        self.assertTrue(merge.full_url.endswith("/pulls/42/merge"))
        self.assertEqual(
            json.loads(merge.data),
            {"merge_method": "squash", "sha": "abc123"},
        )
        self.assertEqual(merge.get_header("Authorization"), "Bearer token-value")
        self.assertEqual(opener.payloads, [])

    def test_no_open_pull_request_is_a_successful_noop(self):
        opener = QueueOpener([])
        result = merge_passing_pull_request("owner/repo", "abc123", "token", opener=opener)
        self.assertEqual(result, "no-open-pr")
        self.assertEqual(len(opener.requests), 1)

    def test_pull_request_targeting_another_branch_is_not_merged(self):
        wrong_base = pull_request()
        wrong_base["base"]["ref"] = "release"
        opener = QueueOpener([wrong_base])
        self.assertEqual(
            merge_passing_pull_request("owner/repo", "abc123", "token", opener=opener),
            "no-open-pr",
        )
        self.assertEqual(len(opener.requests), 1)

    def test_draft_pull_request_is_not_merged(self):
        opener = QueueOpener([pull_request(draft=True)])
        self.assertEqual(
            merge_passing_pull_request("owner/repo", "abc123", "token", opener=opener),
            "draft",
        )
        self.assertEqual(len(opener.requests), 1)

    def test_newer_head_is_not_merged(self):
        opener = QueueOpener([pull_request(head_sha="newer456")])
        self.assertEqual(
            merge_passing_pull_request("owner/repo", "abc123", "token", opener=opener),
            "stale-head",
        )
        self.assertEqual(len(opener.requests), 1)

    def test_do_not_merge_label_is_respected(self):
        opener = QueueOpener([pull_request(labels=("do-not-merge",))])
        self.assertEqual(
            merge_passing_pull_request("owner/repo", "abc123", "token", opener=opener),
            "opted-out",
        )
        self.assertEqual(len(opener.requests), 1)

    def test_missing_formal_check_blocks_merge(self):
        opener = QueueOpener([pull_request()], {"check_runs": []})
        self.assertEqual(
            merge_passing_pull_request("owner/repo", "abc123", "token", opener=opener),
            "missing-formal-check",
        )
        self.assertEqual(len(opener.requests), 2)

    def test_failed_formal_check_blocks_merge(self):
        opener = QueueOpener([pull_request()], formal_check(conclusion="failure"))
        self.assertEqual(
            merge_passing_pull_request("owner/repo", "abc123", "token", opener=opener),
            "formal-check-not-success",
        )
        self.assertEqual(len(opener.requests), 2)

    def test_pending_formal_check_blocks_merge(self):
        opener = QueueOpener([pull_request()], formal_check(status="in_progress", conclusion=None))
        self.assertEqual(
            merge_passing_pull_request("owner/repo", "abc123", "token", opener=opener),
            "formal-check-not-success",
        )
        self.assertEqual(len(opener.requests), 2)

    def test_latest_formal_check_result_wins(self):
        checks = {"check_runs": [
            formal_check(check_id=1)["check_runs"][0],
            formal_check(check_id=2, conclusion="failure")["check_runs"][0],
        ]}
        opener = QueueOpener([pull_request()], checks)
        self.assertEqual(
            merge_passing_pull_request("owner/repo", "abc123", "token", opener=opener),
            "formal-check-not-success",
        )
        self.assertEqual(len(opener.requests), 2)

    def test_github_merge_rejection_fails_closed(self):
        opener = QueueOpener([pull_request()], formal_check(), {"merged": False, "message": "blocked"})
        with self.assertRaisesRegex(RuntimeError, "did not merge"):
            merge_passing_pull_request("owner/repo", "abc123", "token", opener=opener)


if __name__ == "__main__":
    unittest.main(verbosity=2)
