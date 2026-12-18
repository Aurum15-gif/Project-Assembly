#!/usr/bin/env python3
"""Regression tests for the read-only GitHub publication preflight."""
from __future__ import annotations

import subprocess
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from check_publish_readiness import (
    collect_report, parse_github_remote, probe_github_read_access, render_text,
)


def git(root: Path, *args: str) -> str:
    result = subprocess.run(
        ["git", *args], cwd=root, text=True,
        stdout=subprocess.PIPE, stderr=subprocess.PIPE, check=False,
    )
    if result.returncode:
        raise AssertionError(result.stderr)
    return result.stdout.strip()


class PublishReadinessTests(unittest.TestCase):
    def setUp(self) -> None:
        self.temp = tempfile.TemporaryDirectory()
        self.root = Path(self.temp.name)
        git(self.root, "init", "-q")
        git(self.root, "config", "user.name", "Test")
        git(self.root, "config", "user.email", "test@example.invalid")
        workflow = self.root / ".github/workflows/native-validation.yml"
        workflow.parent.mkdir(parents=True)
        workflow.write_text("name: native validation\n", encoding="utf-8")
        (self.root / "README.md").write_text("test repo\n", encoding="utf-8")
        git(self.root, "add", ".")
        git(self.root, "commit", "-qm", "initial")
        git(self.root, "remote", "add", "origin", "https://github.com/Example/Project-Assembly.git")

    def tearDown(self) -> None:
        self.temp.cleanup()

    def test_clean_github_https_checkout_is_ready_without_network_access(self) -> None:
        report = collect_report(self.root)
        self.assertTrue(report["ready"], report["blocking_reasons"])
        self.assertEqual(report["repository"], "example/project-assembly")
        self.assertFalse(report["network_checked"])
        self.assertFalse(report["authentication_checked"])
        self.assertFalse(report["push_performed"])

    def test_github_scp_and_ssh_urls_are_accepted(self) -> None:
        for url in (
            "git@github.com:Example/Project-Assembly.git",
            "ssh://git@github.com/Example/Project-Assembly.git",
            "https://github.com/Example/Project-Assembly",
        ):
            with self.subTest(url=url):
                repo, error = parse_github_remote(url)
                self.assertEqual(repo, "example/project-assembly")
                self.assertIsNone(error)

    def test_local_bundle_remote_is_rejected(self) -> None:
        git(self.root, "remote", "set-url", "origin", "/tmp/project-assembly.bundle")
        report = collect_report(self.root)
        self.assertFalse(report["ready"])
        self.assertFalse(report["origin"]["valid"])
        self.assertTrue(any("not an HTTPS or SSH GitHub URL" in item for item in report["blocking_reasons"]))

    def test_fetch_and_push_urls_must_identify_the_same_repository(self) -> None:
        git(self.root, "remote", "set-url", "--push", "origin", "git@github.com:other/project.git")
        report = collect_report(self.root)
        self.assertFalse(report["ready"])
        self.assertTrue(any("different GitHub repositories" in item for item in report["blocking_reasons"]))

    def test_multiple_fetch_urls_are_rejected(self) -> None:
        git(self.root, "remote", "set-url", "--add", "origin", "https://github.com/other/project.git")
        report = collect_report(self.root)
        self.assertFalse(report["ready"])
        self.assertTrue(any("exactly one fetch URL" in item for item in report["blocking_reasons"]))

    def test_dirty_worktree_is_rejected(self) -> None:
        (self.root / "uncommitted.txt").write_text("not committed\n", encoding="utf-8")
        report = collect_report(self.root)
        self.assertFalse(report["ready"])
        self.assertFalse(report["working_tree_clean"])
        self.assertTrue(any("working tree is not clean" in item for item in report["blocking_reasons"]))

    def test_detached_head_is_rejected(self) -> None:
        git(self.root, "checkout", "--detach", "-q")
        report = collect_report(self.root)
        self.assertFalse(report["ready"])
        self.assertIsNone(report["branch"])
        self.assertTrue(any("HEAD is detached" in item for item in report["blocking_reasons"]))

    def test_embedded_credentials_are_rejected_and_never_reported(self) -> None:
        secret = "top-secret-token"
        git(self.root, "remote", "set-url", "origin", f"https://user:{secret}@github.com/example/repo.git")
        report = collect_report(self.root)
        rendered = render_text(report)
        self.assertFalse(report["ready"])
        self.assertNotIn(secret, rendered)
        self.assertNotIn(secret, str(report))

    def test_missing_or_untracked_workflow_is_rejected(self) -> None:
        git(self.root, "rm", "-q", ".github/workflows/native-validation.yml")
        report = collect_report(self.root)
        self.assertFalse(report["ready"])
        self.assertFalse(report["workflow_present_and_tracked"])


    def test_remote_probe_is_opt_in_and_default_report_stays_offline(self) -> None:
        report = collect_report(self.root)
        self.assertFalse(report["network_checked"])
        self.assertFalse(report["remote_access_checked"])
        self.assertIsNone(report["remote_accessible"])

    def test_remote_probe_success_confirms_read_access_only(self) -> None:
        fake = {
            "checked": True, "reachable": True, "ref_count": 2,
            "timeout_seconds": 7, "failure_reason": None,
        }
        with patch("check_publish_readiness.probe_github_read_access", return_value=fake) as probe:
            report = collect_report(self.root, check_remote=True, remote_timeout=7)
        probe.assert_called_once_with(
            "https://github.com/Example/Project-Assembly.git", 7
        )
        self.assertTrue(report["ready"])
        self.assertTrue(report["remote_access_checked"])
        self.assertTrue(report["remote_accessible"])
        self.assertFalse(report["authentication_checked"])
        self.assertFalse(report["push_performed"])

    def test_remote_probe_failure_blocks_opted_in_preflight(self) -> None:
        fake = {
            "checked": True, "reachable": False, "ref_count": 0,
            "timeout_seconds": 15,
            "failure_reason": "GitHub remote could not be read (network, repository, or credentials)",
        }
        with patch("check_publish_readiness.probe_github_read_access", return_value=fake):
            report = collect_report(self.root, check_remote=True)
        self.assertFalse(report["ready"])
        self.assertTrue(report["remote_access_checked"])
        self.assertFalse(report["remote_accessible"])
        self.assertTrue(any("could not be read" in item for item in report["blocking_reasons"]))

    def test_invalid_origin_skips_remote_network_probe(self) -> None:
        git(self.root, "remote", "set-url", "origin", "/tmp/project-assembly.bundle")
        with patch("check_publish_readiness.probe_github_read_access") as probe:
            report = collect_report(self.root, check_remote=True)
        probe.assert_not_called()
        self.assertFalse(report["network_checked"])
        self.assertIn("skipped", report["remote_probe"]["failure_reason"])

    def test_remote_access_text_does_not_claim_write_permission(self) -> None:
        fake = {
            "checked": True, "reachable": True, "ref_count": 0,
            "timeout_seconds": 15, "failure_reason": None,
        }
        with patch("check_publish_readiness.probe_github_read_access", return_value=fake):
            report = collect_report(self.root, check_remote=True)
        rendered = render_text(report)
        self.assertIn("GitHub remote read access: YES", rendered)
        self.assertIn("Remote write permission: NOT CHECKED", rendered)
        self.assertIn("Push: NOT PERFORMED", rendered)

    def test_remote_timeout_cli_bounds_are_enforced(self) -> None:
        script = Path(__file__).with_name("check_publish_readiness.py")
        result = subprocess.run(
            ["python3", str(script), "--remote-timeout", "0"],
            cwd=self.root, text=True, stdout=subprocess.PIPE,
            stderr=subprocess.PIPE, check=False, timeout=5,
        )
        self.assertEqual(result.returncode, 2)
        self.assertIn("between 1 and 60 seconds", result.stderr)

    def test_probe_counts_refs_and_disables_terminal_prompting(self) -> None:
        result = subprocess.CompletedProcess(
            args=["git", "ls-remote"], returncode=0,
            stdout="a" * 40 + "\trefs/heads/main\n" + "b" * 40 + "\trefs/heads/dev\n",
            stderr="",
        )
        with patch("check_publish_readiness.subprocess.run", return_value=result) as run:
            report = probe_github_read_access("https://github.com/example/repo.git", 9)
        self.assertTrue(report["reachable"])
        self.assertEqual(report["ref_count"], 2)
        args, kwargs = run.call_args
        self.assertEqual(args[0][:3], ["git", "ls-remote", "--heads"])
        self.assertEqual(kwargs["timeout"], 9)
        self.assertEqual(kwargs["env"]["GIT_TERMINAL_PROMPT"], "0")
        self.assertIsNone(report["failure_reason"])

    def test_probe_ssh_uses_batch_mode(self) -> None:
        result = subprocess.CompletedProcess(args=["git"], returncode=0, stdout="", stderr="")
        with patch("check_publish_readiness.subprocess.run", return_value=result) as run:
            report = probe_github_read_access("git@github.com:example/repo.git", 5)
        self.assertTrue(report["reachable"])
        self.assertIn("BatchMode=yes", run.call_args.kwargs["env"]["GIT_SSH_COMMAND"])

    def test_probe_timeout_is_reported_without_exception_details(self) -> None:
        with patch(
            "check_publish_readiness.subprocess.run",
            side_effect=subprocess.TimeoutExpired(cmd="git ls-remote", timeout=3),
        ):
            report = probe_github_read_access("https://github.com/example/repo.git", 3)
        self.assertFalse(report["reachable"])
        self.assertIn("timed out", report["failure_reason"])
        self.assertNotIn("github.com", str(report))

    def test_probe_failure_redacts_remote_error_output(self) -> None:
        result = subprocess.CompletedProcess(
            args=["git"], returncode=128, stdout="", stderr="fatal: secret token at https://github.com/private/repo",
        )
        with patch("check_publish_readiness.subprocess.run", return_value=result):
            report = probe_github_read_access("https://github.com/example/repo.git", 4)
        self.assertFalse(report["reachable"])
        self.assertNotIn("secret", str(report))
        self.assertNotIn("github.com", str(report))

    def test_report_does_not_expose_raw_remote_urls(self) -> None:
        report = collect_report(self.root)
        rendered = render_text(report)
        self.assertNotIn("https://", rendered)
        self.assertNotIn("github.com/", rendered)
        self.assertTrue(report["origin"]["raw_urls_redacted"])


if __name__ == "__main__":
    unittest.main(verbosity=2)
