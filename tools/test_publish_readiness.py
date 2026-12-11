#!/usr/bin/env python3
"""Regression tests for the read-only GitHub publication preflight."""
from __future__ import annotations

import subprocess
import tempfile
import unittest
from pathlib import Path

from check_publish_readiness import collect_report, parse_github_remote, render_text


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

    def test_report_does_not_expose_raw_remote_urls(self) -> None:
        report = collect_report(self.root)
        rendered = render_text(report)
        self.assertNotIn("https://", rendered)
        self.assertNotIn("github.com/", rendered)
        self.assertTrue(report["origin"]["raw_urls_redacted"])


if __name__ == "__main__":
    unittest.main(verbosity=2)
