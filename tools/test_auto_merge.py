#!/usr/bin/env python3
"""Behavior tests for the GitHub-hosted runner's GitHub REST auto-merge helper."""
from __future__ import annotations

import json
import unittest
from pathlib import Path
import sys

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / ".github" / "scripts"))

from auto_merge import dispatch_main_validation, merge_passing_pull_request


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


def check_run(name, *, status="completed", conclusion="success", check_id=1):
    return {
        "id": check_id,
        "name": name,
        "status": status,
        "conclusion": conclusion,
    }


def validation_checks(
    *,
    native_status="completed",
    native_conclusion="success",
    formal_status="completed",
    formal_conclusion="success",
    native_id=1,
    formal_id=2,
):
    return {
        "check_runs": [
            check_run(
                "Assemble, link, and boot with OVMF",
                status=native_status,
                conclusion=native_conclusion,
                check_id=native_id,
            ),
            check_run(
                "Machine-checked Lean proofs and axiom audit",
                status=formal_status,
                conclusion=formal_conclusion,
                check_id=formal_id,
            ),
        ]
    }


def pull_request(*, draft=False, head_sha="abc123", labels=(), author="Aurum15-gif"):
    return {
        "number": 42,
        "state": "open",
        "draft": draft,
        "head": {"sha": head_sha},
        "base": {"ref": "main"},
        "user": {"login": author},
        "labels": [{"name": label} for label in labels],
    }


class AutoMergeTests(unittest.TestCase):
    def test_exact_validated_head_is_squash_merged_through_rest_api(self):
        opener = QueueOpener([pull_request()], validation_checks(), {"merged": True})
        result = merge_passing_pull_request(
            "owner/repo", "abc123", "token-value",
            api_url="https://api.example.test", opener=opener,
        )
        self.assertEqual(result, "merged")
        self.assertEqual(len(opener.requests), 3)
        lookup, checks, merge = (item[0] for item in opener.requests)
        self.assertEqual(lookup.get_method(), "GET")
        self.assertIn("/commits/abc123/pulls", lookup.full_url)
        self.assertEqual(checks.get_method(), "GET")
        self.assertIn("/commits/abc123/check-runs", checks.full_url)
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

    def test_unauthorized_author_is_never_merged(self):
        opener = QueueOpener([pull_request(author="outside-contributor")])
        self.assertEqual(
            merge_passing_pull_request("owner/repo", "abc123", "token", opener=opener),
            "unauthorized-author",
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

    def test_missing_native_check_blocks_merge(self):
        checks = {"check_runs": [check_run("Machine-checked Lean proofs and axiom audit")]}
        opener = QueueOpener([pull_request()], checks)
        self.assertEqual(
            merge_passing_pull_request("owner/repo", "abc123", "token", opener=opener),
            "missing-native-check",
        )
        self.assertEqual(len(opener.requests), 2)

    def test_failed_native_check_blocks_merge(self):
        opener = QueueOpener(
            [pull_request()],
            validation_checks(native_conclusion="failure"),
        )
        self.assertEqual(
            merge_passing_pull_request("owner/repo", "abc123", "token", opener=opener),
            "native-check-not-success",
        )
        self.assertEqual(len(opener.requests), 2)

    def test_pending_native_check_blocks_merge(self):
        opener = QueueOpener(
            [pull_request()],
            validation_checks(native_status="in_progress", native_conclusion=None),
        )
        self.assertEqual(
            merge_passing_pull_request("owner/repo", "abc123", "token", opener=opener),
            "native-check-not-success",
        )
        self.assertEqual(len(opener.requests), 2)

    def test_missing_formal_check_blocks_merge(self):
        checks = {"check_runs": [check_run("Assemble, link, and boot with OVMF")]}
        opener = QueueOpener([pull_request()], checks)
        self.assertEqual(
            merge_passing_pull_request("owner/repo", "abc123", "token", opener=opener),
            "missing-formal-check",
        )
        self.assertEqual(len(opener.requests), 2)

    def test_failed_formal_check_blocks_merge(self):
        opener = QueueOpener(
            [pull_request()],
            validation_checks(formal_conclusion="failure"),
        )
        self.assertEqual(
            merge_passing_pull_request("owner/repo", "abc123", "token", opener=opener),
            "formal-check-not-success",
        )
        self.assertEqual(len(opener.requests), 2)

    def test_pending_formal_check_blocks_merge(self):
        opener = QueueOpener(
            [pull_request()],
            validation_checks(formal_status="in_progress", formal_conclusion=None),
        )
        self.assertEqual(
            merge_passing_pull_request("owner/repo", "abc123", "token", opener=opener),
            "formal-check-not-success",
        )
        self.assertEqual(len(opener.requests), 2)

    def test_latest_formal_check_result_wins(self):
        checks = validation_checks()["check_runs"]
        checks.append(check_run(
            "Machine-checked Lean proofs and axiom audit",
            conclusion="failure",
            check_id=3,
        ))
        opener = QueueOpener([pull_request()], {"check_runs": checks})
        self.assertEqual(
            merge_passing_pull_request("owner/repo", "abc123", "token", opener=opener),
            "formal-check-not-success",
        )
        self.assertEqual(len(opener.requests), 2)

    def test_github_merge_rejection_fails_closed(self):
        opener = QueueOpener(
            [pull_request()],
            validation_checks(),
            {"merged": False, "message": "blocked"},
        )
        with self.assertRaisesRegex(RuntimeError, "did not merge"):
            merge_passing_pull_request("owner/repo", "abc123", "token", opener=opener)




class MainValidationDispatchTests(unittest.TestCase):
    def test_dispatch_starts_native_validation_on_main(self):
        opener = QueueOpener({})
        dispatch_main_validation(
            "owner/repo", "token-value",
            api_url="https://api.example.test", opener=opener,
        )
        (request, _timeout), = opener.requests
        self.assertEqual(request.get_method(), "POST")
        self.assertEqual(
            request.full_url,
            "https://api.example.test/repos/owner/repo/actions/workflows/native-validation.yml/dispatches",
        )
        self.assertEqual(json.loads(request.data), {"ref": "main"})
        self.assertEqual(request.get_header("Authorization"), "Bearer token-value")

    def test_dispatched_workflow_exists_and_accepts_manual_runs(self):
        import yaml
        from auto_merge import MAIN_VALIDATION_WORKFLOW

        workflow = Path(__file__).resolve().parents[1] / ".github" / "workflows" / MAIN_VALIDATION_WORKFLOW
        triggers = yaml.safe_load(workflow.read_text(encoding="utf-8"))[True]
        self.assertIn("workflow_dispatch", triggers)

    def test_main_dispatches_only_after_a_merge(self):
        import auto_merge

        calls = []
        original_merge = auto_merge.merge_passing_pull_request
        original_dispatch = auto_merge.dispatch_main_validation
        original_delete = auto_merge.delete_merged_branches
        env = {"REPO": "owner/repo", "HEAD_SHA": "abc123", "GITHUB_TOKEN": "t"}
        saved = {key: auto_merge.os.environ.get(key) for key in env}
        try:
            auto_merge.os.environ.update(env)
            auto_merge.dispatch_main_validation = lambda repo, token: calls.append(repo)
            auto_merge.delete_merged_branches = lambda repo, token: calls.append("delete")
            for outcome, expected in (
                ("merged", ["owner/repo", "delete"]), ("draft", []), ("stale-head", []),
            ):
                calls.clear()
                auto_merge.merge_passing_pull_request = lambda *_a, _o=outcome: _o
                with self.subTest(outcome=outcome):
                    self.assertEqual(auto_merge.main(), 0)
                    self.assertEqual(calls, expected)
        finally:
            auto_merge.merge_passing_pull_request = original_merge
            auto_merge.dispatch_main_validation = original_dispatch
            auto_merge.delete_merged_branches = original_delete
            for key, value in saved.items():
                if value is None:
                    auto_merge.os.environ.pop(key, None)
                else:
                    auto_merge.os.environ[key] = value


class DeleteMergedBranchesTests(unittest.TestCase):
    def test_only_branches_whose_work_is_on_main_are_deleted(self):
        from auto_merge import delete_merged_branches

        branches = [
            {"name": "main"},
            {"name": "squashed", "protected": False},
            {"name": "open-pr"},
            {"name": "unmerged-work"},
            {"name": "closed-unmerged"},
            {"name": "no-new-commits"},
        ]
        opener = QueueOpener(
            branches,
            [{"state": "closed", "merged_at": "2026-12-18T00:00:00Z"}], {},
            [{"state": "open", "merged_at": None}],
            [], {"ahead_by": 3},
            [{"state": "closed", "merged_at": None}], {},
            [], {"ahead_by": 0}, {},
        )
        deleted = delete_merged_branches("owner/repo", "token", opener=opener)
        self.assertEqual(deleted, ["squashed", "closed-unmerged", "no-new-commits"])
        deletes = [r.full_url for r, _ in opener.requests if r.get_method() == "DELETE"]
        self.assertEqual(deletes, [
            "https://api.github.com/repos/owner/repo/git/refs/heads/squashed",
            "https://api.github.com/repos/owner/repo/git/refs/heads/closed-unmerged",
            "https://api.github.com/repos/owner/repo/git/refs/heads/no-new-commits",
        ])
        self.assertEqual(opener.payloads, [])

    def test_slash_branch_names_keep_their_path(self):
        from auto_merge import delete_merged_branches

        opener = QueueOpener(
            [{"name": "m635/x"}],
            [{"state": "closed", "merged_at": "2026-12-18T00:00:00Z"}], {},
        )
        self.assertEqual(delete_merged_branches("owner/repo", "token", opener=opener), ["m635/x"])
        self.assertTrue(opener.requests[1][0].full_url.endswith("head=owner:m635%2Fx"))
        self.assertTrue(opener.requests[2][0].full_url.endswith("/git/refs/heads/m635/x"))

    def test_cleanup_workflow_runs_after_merges_and_on_a_schedule(self):
        import yaml

        workflow = ROOT / ".github" / "workflows" / "delete-merged-branches.yml"
        data = yaml.safe_load(workflow.read_text(encoding="utf-8"))
        triggers = data[True]
        for trigger in ("pull_request", "schedule", "workflow_dispatch"):
            self.assertIn(trigger, triggers)
        self.assertEqual(data["permissions"]["contents"], "write")


if __name__ == "__main__":
    unittest.main(verbosity=2)
