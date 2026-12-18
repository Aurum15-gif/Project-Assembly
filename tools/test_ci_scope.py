#!/usr/bin/env python3
"""Check which CI checks each kind of change selects."""
from __future__ import annotations

import unittest

from ci_scope import binding_only, changed_paths, classify, main
from contextlib import chdir
from unittest.mock import patch
import os
import subprocess
from invalidate_certificate_modules import invalidate
from tempfile import TemporaryDirectory
from pathlib import Path


class CiScopeTests(unittest.TestCase):
    def test_proof_only_change_runs_only_lean(self):
        self.assertEqual(classify(["formal/ProjectAssembly/EcamWidth.lean"]),
                         {"host": False, "boot": False, "lean": True})

    def test_certificate_change_selects_native_and_proof_jobs(self):
        self.assertEqual(classify(["formal/ProjectAssembly/EcamWidth.hex"]),
                         {"host": True, "boot": False, "lean": True})

    def test_kernel_change_runs_host_and_boot_but_not_lean(self):
        self.assertEqual(classify(["kernel/mm/boot_map.asm"]),
                         {"host": True, "boot": True, "lean": False})

    def test_documentation_change_runs_nothing(self):
        self.assertEqual(classify(["AGENTS.md", "docs/VISION.md"]),
                         {"host": False, "boot": False, "lean": False})

    def test_host_tool_change_skips_boot_and_lean(self):
        self.assertEqual(classify(["tools/test_page_allocator.py"]),
                         {"host": True, "boot": False, "lean": False})

    def test_qemu_tool_change_runs_boot(self):
        self.assertTrue(classify(["tools/qemu_init_test.py"])["boot"])

    def test_workflow_change_runs_everything(self):
        self.assertEqual(classify([".github/workflows/native-validation.yml"]),
                         {"host": True, "boot": True, "lean": True})


    def test_job_outputs_include_the_binding_decision(self):
        with TemporaryDirectory() as root:
            for paths, expected in [
                (["formal/Foo.hex"], "true"),
                (["formal/Foo.hex", "kernel/foo.asm"], "false"),
                (["README.md"], "false"),
                (None, "false"),
            ]:
                out = Path(root) / "output"
                out.write_text("")
                with patch("ci_scope.changed_paths", return_value=paths):
                    self.assertEqual(main(["--github-output", str(out)]), 0)
                values = dict(line.split("=") for line in out.read_text().splitlines())
                self.assertEqual(set(values), {"host", "boot", "lean", "binding_only"})
                self.assertEqual(values["binding_only"], expected)
                if paths is None:
                    self.assertEqual([values[k] for k in ("host", "boot", "lean")], ["true"] * 3)

    def test_binding_scope_excludes_mixed_native_changes(self):
        paths = ["formal/Foo.lean", "formal/Foo.hex", "docs/status.md",
                 "tools/verify_artifacts.py", "tools/test_artifact_verifier.py"]
        self.assertTrue(binding_only(paths))
        for extra in ("kernel/foo.asm", "Makefile", "tools/test_page_allocator.py"):
            self.assertFalse(binding_only(paths + [extra]))
        self.assertFalse(binding_only(["formal/Foo.lean"]))

    def test_init_boot_inputs_select_qemu(self):
        for path in ("tools/test_elf64.py", "tools/elf64_model.py",
                     "tools/fixtures/init_probe.asm", "tools/fixtures/dynamic_interpreter_entry.asm"):
            self.assertTrue(classify([path])["boot"], path)

    def test_scope_and_cache_tools_require_lean(self):
        for name in ("ci_scope", "invalidate_certificate_modules"):
            self.assertTrue(classify([f"tools/{name}.py"])["lean"])


class ChangeRangeTests(unittest.TestCase):
    def test_push_includes_earlier_commits_and_rename_source(self):
        with TemporaryDirectory() as root, chdir(root):
            def git(*args):
                return subprocess.check_output(
                    ["git", "-c", "user.name=Test", "-c", "user.email=test@example.org", *args],
                    text=True,
                ).strip()

            git("init", "-q")
            Path("kernel").mkdir()
            Path("kernel/old.asm").write_text("ret")
            git("add", ".")
            git("commit", "-qm", "base")
            before = git("rev-parse", "HEAD")
            git("mv", "kernel/old.asm", "notes.md")
            git("commit", "-qm", "move")
            Path("notes.md").write_text("ret\n")
            git("commit", "-qam", "docs")
            with patch.dict(os.environ, GITHUB_EVENT_NAME="push", PUSH_BEFORE=before):
                self.assertCountEqual(changed_paths(), ["kernel/old.asm", "notes.md"])
                self.assertTrue(classify(changed_paths())["boot"])
            with patch.dict(os.environ, GITHUB_EVENT_NAME="pull_request"):
                self.assertEqual(changed_paths(), ["notes.md"])
            with patch.dict(os.environ, GITHUB_EVENT_NAME="push", PUSH_BEFORE="0" * 40):
                self.assertIsNone(changed_paths())


class CertificateInvalidationTests(unittest.TestCase):
    def test_restored_cache_tracks_actual_certificate_bytes(self):
        with TemporaryDirectory() as root:
            formal, build = Path(root) / "formal", Path(root) / "build"
            src = formal / "ProjectAssembly"
            out = build / "lib/lean/ProjectAssembly"
            src.mkdir(parents=True)
            out.mkdir(parents=True)
            for name in ("A", "B"):
                (src / f"{name}.lean").write_text(f'def code := include_str "{name}.hex"')
                (src / f"{name}.hex").write_text("00")
            stale = out / "A.olean"
            stale.touch()
            invalidate(formal, build)
            self.assertFalse(stale.exists())
            out.mkdir(parents=True, exist_ok=True)
            other = out / "B.olean"
            stale.touch()
            other.touch()
            invalidate(formal, build)
            self.assertTrue(stale.exists())
            (src / "A.hex").write_text("01")
            invalidate(formal, build)
            self.assertFalse(stale.exists())
            self.assertTrue(other.exists())
            # A missing embedded file must never leave an old proof usable.
            (src / "B.hex").unlink()
            invalidate(formal, build)
            self.assertFalse(other.exists())


if __name__ == "__main__":
    unittest.main(verbosity=2)
