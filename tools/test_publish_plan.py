#!/usr/bin/env python3
"""Tests for the non-executing, exact-ref GitHub publication planner."""
from __future__ import annotations

import subprocess
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from create_publish_plan import collect_publish_plan, probe_publication_refs, render_text

BRANCH = "work/milestone-102-safe-publication-plan"
TAG = "milestone-102-safe-publication-plan"
BRANCH_REF = f"refs/heads/{BRANCH}"
TAG_REF = f"refs/tags/{TAG}"


def git(root: Path, *args: str) -> str:
    result = subprocess.run(
        ["git", *args], cwd=root, text=True,
        stdout=subprocess.PIPE, stderr=subprocess.PIPE,
        check=False, timeout=5,
    )
    if result.returncode:
        raise AssertionError(result.stderr)
    return result.stdout.strip()


class PublishPlanTests(unittest.TestCase):
    def setUp(self) -> None:
        self.temp = tempfile.TemporaryDirectory()
        self.root = Path(self.temp.name)
        git(self.root, "init", "-q")
        git(self.root, "config", "user.name", "Test")
        git(self.root, "config", "user.email", "test@example.invalid")
        workflow = self.root / ".github/workflows/native-validation.yml"
        workflow.parent.mkdir(parents=True)
        workflow.write_text("name: native validation\n", encoding="utf-8")
        (self.root / "README.md").write_text("publication planner fixture\n", encoding="utf-8")
        git(self.root, "add", ".")
        git(self.root, "commit", "-qm", "initial")
        git(self.root, "switch", "-qc", BRANCH)
        (self.root / "second.txt").write_text("second commit\n", encoding="utf-8")
        git(self.root, "add", "second.txt")
        git(self.root, "commit", "-qm", "second commit")
        self.parent_commit = git(self.root, "rev-parse", "HEAD^")
        git(self.root, "tag", "-a", TAG, "-m", "milestone checkpoint")
        git(self.root, "remote", "add", "origin", "https://github.com/Example/Project-Assembly.git")
        self.commit = git(self.root, "rev-parse", "HEAD")
        self.tag_object = git(self.root, "rev-parse", f"refs/tags/{TAG}")

    def tearDown(self) -> None:
        self.temp.cleanup()

    def plan_with_refs(self, refs: dict[str, str]):
        fake = {
            "checked": True,
            "reachable": True,
            "refs": refs,
            "timeout_seconds": 11,
            "failure_reason": None,
        }
        with patch("create_publish_plan.probe_publication_refs", return_value=fake) as probe:
            plan = collect_publish_plan(self.root, timeout_seconds=11)
        probe.assert_called_once_with(
            "https://github.com/Example/Project-Assembly.git",
            [BRANCH_REF, TAG_REF],
            11,
        )
        return plan

    def test_empty_remote_emits_exact_branch_and_tag_refspecs(self) -> None:
        plan = self.plan_with_refs({})
        self.assertEqual(plan["status"], "READY_FOR_REVIEW")
        self.assertTrue(plan["ready"])
        self.assertTrue(plan["branch_push_required"])
        self.assertTrue(plan["tag_push_required"])
        self.assertEqual(
            plan["push_argv"],
            [
                "git", "push", "--atomic", "--porcelain", "--no-follow-tags",
                f"--force-with-lease={BRANCH_REF}:",
                f"--force-with-lease={TAG_REF}:",
                "origin", f"HEAD:{BRANCH_REF}", TAG_REF,
            ],
        )

    def test_plan_never_contains_unconditional_force_or_bulk_tag_options(self) -> None:
        plan = self.plan_with_refs({})
        command = plan["push_argv"]
        self.assertNotIn("--force", command)
        self.assertNotIn("-f", command)
        self.assertIn("--atomic", command)
        leases = [item for item in command if item.startswith("--force-with-lease=")]
        self.assertEqual(
            leases,
            [f"--force-with-lease={BRANCH_REF}:", f"--force-with-lease={TAG_REF}:"]
        )
        self.assertNotIn("--all", command)
        self.assertNotIn("--tags", command)
        self.assertNotIn("*", " ".join(command))
        self.assertFalse(plan["push_command_performed"])
        self.assertFalse(plan["write_permission_checked"])

    def test_matching_remote_branch_and_tag_need_no_push(self) -> None:
        plan = self.plan_with_refs({BRANCH_REF: self.commit, TAG_REF: self.tag_object})
        self.assertEqual(plan["status"], "ALREADY_PUBLISHED")
        self.assertTrue(plan["ready"])
        self.assertIsNone(plan["push_argv"])
        self.assertEqual(plan["remote_branch_state"], "same_commit")
        self.assertEqual(plan["remote_tag_state"], "same_tag_object")

    def test_matching_branch_with_missing_tag_pushes_only_tag(self) -> None:
        plan = self.plan_with_refs({BRANCH_REF: self.commit})
        self.assertEqual(plan["push_argv"][-1], TAG_REF)
        self.assertIn(f"--force-with-lease={TAG_REF}:", plan["push_argv"])
        self.assertNotIn(f"--force-with-lease={BRANCH_REF}:", plan["push_argv"])
        self.assertFalse(plan["branch_push_required"])
        self.assertTrue(plan["tag_push_required"])

    def test_matching_tag_with_missing_branch_pushes_only_branch(self) -> None:
        plan = self.plan_with_refs({TAG_REF: self.tag_object})
        self.assertEqual(plan["push_argv"][-1], f"HEAD:{BRANCH_REF}")
        self.assertIn(f"--force-with-lease={BRANCH_REF}:", plan["push_argv"])
        self.assertNotIn(f"--force-with-lease={TAG_REF}:", plan["push_argv"])
        self.assertFalse(plan["tag_push_required"])
        self.assertTrue(plan["branch_push_required"])

    def test_existing_branch_at_different_commit_blocks_without_command(self) -> None:
        plan = self.plan_with_refs({BRANCH_REF: "a" * 40})
        self.assertEqual(plan["status"], "BLOCKED")
        self.assertIsNone(plan["push_argv"])
        self.assertIn("different commit", " ".join(plan["blocking_reasons"]))

    def test_existing_tag_with_different_object_is_never_replaced(self) -> None:
        plan = self.plan_with_refs({TAG_REF: "b" * 40})
        self.assertEqual(plan["status"], "BLOCKED")
        self.assertIsNone(plan["push_argv"])
        self.assertIn("replacement is forbidden", " ".join(plan["blocking_reasons"]))

    def test_invalid_local_bundle_remote_stops_before_network(self) -> None:
        git(self.root, "remote", "set-url", "origin", "/tmp/project-assembly.bundle")
        with patch("create_publish_plan.probe_publication_refs") as probe:
            plan = collect_publish_plan(self.root)
        probe.assert_not_called()
        self.assertEqual(plan["status"], "BLOCKED")
        self.assertFalse(plan["remote_query_checked"])

    def test_dirty_tree_stops_before_network(self) -> None:
        (self.root / "uncommitted.txt").write_text("dirty\n", encoding="utf-8")
        with patch("create_publish_plan.probe_publication_refs") as probe:
            plan = collect_publish_plan(self.root)
        probe.assert_not_called()
        self.assertFalse(plan["ready"])
        self.assertTrue(any("working tree is not clean" in item for item in plan["blocking_reasons"]))

    def test_missing_or_mispointed_milestone_tag_stops_before_network(self) -> None:
        git(self.root, "tag", "-d", TAG)
        with patch("create_publish_plan.probe_publication_refs") as probe:
            missing = collect_publish_plan(self.root)
        probe.assert_not_called()
        self.assertIn("missing", " ".join(missing["blocking_reasons"]))

        (self.root / "third.txt").write_text("third commit\n", encoding="utf-8")
        git(self.root, "add", "third.txt")
        git(self.root, "commit", "-qm", "third")
        git(self.root, "tag", "-a", TAG, "HEAD^", "-m", "wrong milestone")
        with patch("create_publish_plan.probe_publication_refs") as probe:
            wrong = collect_publish_plan(self.root)
        probe.assert_not_called()
        self.assertIn("does not resolve", " ".join(wrong["blocking_reasons"]))

    def test_explicit_invalid_tag_is_rejected(self) -> None:
        plan = collect_publish_plan(self.root, tag_override="../bad")
        self.assertEqual(plan["status"], "BLOCKED")
        self.assertIn("valid Git ref", " ".join(plan["blocking_reasons"]))

    def test_remote_probe_timeout_is_bounded_and_redacted(self) -> None:
        with patch(
            "create_publish_plan.subprocess.run",
            side_effect=subprocess.TimeoutExpired(cmd="git ls-remote", timeout=4),
        ) as run:
            result = probe_publication_refs(
                "https://github.com/example/repo.git", [BRANCH_REF, TAG_REF], 4
            )
        self.assertFalse(result["reachable"])
        self.assertIn("timed out", result["failure_reason"])
        self.assertNotIn("github.com", str(result))
        self.assertEqual(run.call_args.kwargs["timeout"], 4)
        self.assertEqual(run.call_args.kwargs["env"]["GIT_TERMINAL_PROMPT"], "0")

    def test_ssh_probe_uses_batch_mode_and_exact_ref_arguments(self) -> None:
        completed = subprocess.CompletedProcess(
            args=["git"], returncode=0,
            stdout=f"{self.commit}\t{BRANCH_REF}\n{self.tag_object}\t{TAG_REF}\n",
            stderr="",
        )
        with patch("create_publish_plan.subprocess.run", return_value=completed) as run:
            result = probe_publication_refs(
                "git@github.com:example/repo.git", [BRANCH_REF, TAG_REF], 12
            )
        args, kwargs = run.call_args
        self.assertEqual(args[0], ["git", "ls-remote", "--refs", "git@github.com:example/repo.git", BRANCH_REF, TAG_REF])
        self.assertIn("BatchMode=yes", kwargs["env"]["GIT_SSH_COMMAND"])
        self.assertEqual(result["refs"], {BRANCH_REF: self.commit, TAG_REF: self.tag_object})

    def test_unexpected_or_malformed_remote_ref_response_fails_closed(self) -> None:
        bad_response = subprocess.CompletedProcess(
            args=["git"], returncode=0,
            stdout=f"{self.commit}\trefs/heads/unrequested\n", stderr="",
        )
        with patch("create_publish_plan.subprocess.run", return_value=bad_response):
            result = probe_publication_refs(
                "https://github.com/example/repo.git", [BRANCH_REF, TAG_REF], 5
            )
        self.assertFalse(result["reachable"])
        self.assertIn("unexpected", result["failure_reason"])
        self.assertEqual(result["refs"], {})

    def test_empty_remote_repository_is_valid_and_publishable(self) -> None:
        plan = self.plan_with_refs({})
        self.assertTrue(plan["ready"])
        self.assertEqual(plan["remote_ref_count"], 0)
        self.assertEqual(plan["status"], "READY_FOR_REVIEW")

    def test_text_report_states_no_push_or_write_check_occurred(self) -> None:
        plan = self.plan_with_refs({})
        rendered = render_text(plan)
        self.assertIn("Write permission: NOT CHECKED", rendered)
        self.assertIn("Push performed: NO", rendered)
        self.assertIn("not executed", rendered)
        self.assertIn("atomic, create-only", rendered)
        self.assertIn("empty expected-value lease", rendered)
        self.assertNotIn("https://", rendered)

    def _plan_for_bare_remote(self, bare_remote: Path):
        base = {
            "ready": True,
            "branch": BRANCH,
            "commit": self.commit,
            "repository": "Example/Project-Assembly",
            "blocking_reasons": [],
        }
        with (
            patch("create_publish_plan.collect_report", return_value=base),
            patch("create_publish_plan._remote_urls", return_value=(
                ["https://github.com/Example/Project-Assembly.git"], None
            )),
            patch("create_publish_plan.parse_github_remote", return_value=(
                "Example/Project-Assembly", None
            )),
            patch("create_publish_plan.probe_publication_refs", return_value={
                "checked": True,
                "reachable": True,
                "refs": {},
                "timeout_seconds": 11,
                "failure_reason": None,
            }),
        ):
            plan = collect_publish_plan(self.root, timeout_seconds=11)
        self.assertEqual(plan["status"], "READY_FOR_REVIEW")
        git(self.root, "remote", "set-url", "origin", str(bare_remote))
        return plan

    def _new_bare_remote(self) -> Path:
        bare = Path(self.temp.name) / "remote.git"
        subprocess.run(
            ["git", "init", "--bare", "-q", str(bare)],
            check=True, timeout=5,
        )
        return bare

    def _seed_remote_object(self, bare: Path, object_id: str) -> None:
        # Transfer the object into the isolated bare remote under a temporary
        # ref, so the following update-ref simulates a concurrent remote actor.
        git(
            self.root, "--git-dir", str(bare), "fetch", str(self.root),
            f"{object_id}:refs/heads/m103-test-seed",
        )
        git(self.root, "--git-dir", str(bare), "update-ref", "-d", "refs/heads/m103-test-seed")

    def _run_reviewed_push(self, plan: dict[str, object]) -> subprocess.CompletedProcess[str]:
        command = plan["push_argv"]
        assert isinstance(command, list)
        return subprocess.run(
            command, cwd=self.root, text=True,
            stdout=subprocess.PIPE, stderr=subprocess.PIPE,
            check=False, timeout=10,
        )

    def test_atomic_plan_publishes_exact_refs_to_an_empty_bare_remote(self) -> None:
        bare = self._new_bare_remote()
        plan = self._plan_for_bare_remote(bare)
        pushed = self._run_reviewed_push(plan)
        self.assertEqual(pushed.returncode, 0, pushed.stderr)
        self.assertEqual(
            git(self.root, "--git-dir", str(bare), "rev-parse", BRANCH_REF),
            self.commit,
        )
        self.assertEqual(
            git(self.root, "--git-dir", str(bare), "rev-parse", TAG_REF),
            self.tag_object,
        )
        refs = git(self.root, "--git-dir", str(bare), "for-each-ref", "--format=%(refname)")
        self.assertEqual(set(refs.splitlines()), {BRANCH_REF, TAG_REF})

    def test_branch_created_after_probe_is_not_fast_forwarded(self) -> None:
        bare = self._new_bare_remote()
        plan = self._plan_for_bare_remote(bare)
        # Simulate a concurrent actor creating the target branch at an ancestor
        # after ls-remote but before the reviewed push command is executed.
        self._seed_remote_object(bare, self.parent_commit)
        git(self.root, "--git-dir", str(bare), "update-ref", BRANCH_REF, self.parent_commit)
        pushed = self._run_reviewed_push(plan)
        self.assertNotEqual(pushed.returncode, 0)
        self.assertIn("atomic push failed", pushed.stderr.lower())
        self.assertEqual(
            git(self.root, "--git-dir", str(bare), "rev-parse", BRANCH_REF),
            self.parent_commit,
        )
        with self.assertRaises(AssertionError):
            git(self.root, "--git-dir", str(bare), "show-ref", "--verify", TAG_REF)

    def test_tag_created_after_probe_aborts_atomic_branch_creation(self) -> None:
        bare = self._new_bare_remote()
        plan = self._plan_for_bare_remote(bare)
        # Simulate a conflicting lightweight tag appearing after the read-only
        # probe. The tag lease must fail and --atomic must leave the branch absent.
        self._seed_remote_object(bare, self.parent_commit)
        git(self.root, "--git-dir", str(bare), "update-ref", TAG_REF, self.parent_commit)
        pushed = self._run_reviewed_push(plan)
        self.assertNotEqual(pushed.returncode, 0)
        self.assertEqual(
            git(self.root, "--git-dir", str(bare), "rev-parse", TAG_REF),
            self.parent_commit,
        )
        with self.assertRaises(AssertionError):
            git(self.root, "--git-dir", str(bare), "show-ref", "--verify", BRANCH_REF)

    def test_cli_timeout_bounds_are_enforced(self) -> None:
        script = Path(__file__).with_name("create_publish_plan.py")
        result = subprocess.run(
            ["python3", str(script), "--remote-timeout", "61"],
            cwd=self.root, text=True, stdout=subprocess.PIPE,
            stderr=subprocess.PIPE, check=False, timeout=5,
        )
        self.assertEqual(result.returncode, 2)
        self.assertIn("between 1 and 60 seconds", result.stderr)


if __name__ == "__main__":
    unittest.main(verbosity=2)
