#!/usr/bin/env python3
"""Verify missing native tools stop the build before touching build outputs."""
from __future__ import annotations

import os
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile
import unittest

ROOT = Path(__file__).resolve().parents[1]


class NativePreflightTests(unittest.TestCase):
    def test_missing_nasm_preserves_existing_build_and_creates_no_staging_state(self) -> None:
        with tempfile.TemporaryDirectory(prefix="project-assembly-preflight-") as temporary:
            workspace = Path(temporary)
            repo = workspace / "repo"
            fake_bin = workspace / "bin"
            fake_bin.mkdir()

            ignored = shutil.ignore_patterns(
                ".git",
                "build",
                ".build.lock",
                ".build-staging.*",
                ".build-backup.*",
                "__pycache__",
                "*.pyc",
            )
            shutil.copytree(ROOT, repo, ignore=ignored)

            # Supply only the interpreter and tools needed to reach the native
            # prerequisite check. NASM, QEMU, and OVMF intentionally remain absent.
            required_links = {
                "bash": shutil.which("bash"),
                "dirname": shutil.which("dirname"),
                "python3": sys.executable,
                "lld-link": shutil.which("lld-link"),
                "ld.lld": shutil.which("ld.lld"),
            }
            for name, target in required_links.items():
                self.assertIsNotNone(target, f"test prerequisite missing: {name}")
                (fake_bin / name).symlink_to(target)

            build = repo / "build"
            build.mkdir()
            sentinel = build / "preserve-me.bin"
            sentinel_bytes = b"existing verified build must remain untouched\x00\xff"
            sentinel.write_bytes(sentinel_bytes)
            before_entries = sorted(path.name for path in repo.iterdir())

            env = dict(os.environ)
            env["PATH"] = str(fake_bin)
            env.pop("OVMF_CODE", None)
            env.pop("OVMF_VARS", None)
            result = subprocess.run(
                ["/usr/bin/make", "native-build"],
                cwd=repo,
                env=env,
                text=True,
                capture_output=True,
                timeout=30,
                check=False,
            )

            output = result.stdout + result.stderr
            self.assertNotEqual(result.returncode, 0, output)
            self.assertIn("Native build readiness: BLOCKED", output)
            self.assertIn("[MISSING] nasm", output)
            self.assertEqual(sentinel.read_bytes(), sentinel_bytes)
            self.assertFalse((repo / ".build.lock").exists())
            self.assertFalse(any(repo.glob(".build-staging.*")))
            self.assertFalse(any(repo.glob(".build-backup.*")))
            self.assertEqual(sorted(path.name for path in repo.iterdir()), before_entries)

    def test_preflight_failure_does_not_report_assembly_or_link_success(self) -> None:
        with tempfile.TemporaryDirectory(prefix="project-assembly-doctor-") as temporary:
            fake_bin = Path(temporary)
            for name in ("bash", "dirname", "python3", "lld-link", "ld.lld"):
                target = sys.executable if name == "python3" else shutil.which(name)
                self.assertIsNotNone(target, f"test prerequisite missing: {name}")
                (fake_bin / name).symlink_to(target)
            env = dict(os.environ, PATH=str(fake_bin))
            result = subprocess.run(
                [sys.executable, str(ROOT / "tools" / "check_environment.py"), "--require-build"],
                cwd=ROOT,
                env=env,
                text=True,
                capture_output=True,
                timeout=10,
                check=False,
            )
            self.assertEqual(result.returncode, 1, result.stdout + result.stderr)
            self.assertIn("Native build readiness: BLOCKED", result.stdout)
            self.assertNotIn("Native build readiness: READY", result.stdout)


if __name__ == "__main__":
    unittest.main(verbosity=2)
