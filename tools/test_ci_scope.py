#!/usr/bin/env python3
"""Check which CI checks each kind of change selects."""
from __future__ import annotations

import unittest

from ci_scope import changed_paths, classify, main
from contextlib import chdir
from unittest.mock import patch
import os
import subprocess
from tempfile import TemporaryDirectory
from pathlib import Path


class CiScopeTests(unittest.TestCase):
    def test_kernel_change_runs_host_and_boot(self):
        self.assertEqual(classify(["kernel/mm/boot_map.rs"]), {"host": True, "boot": True})

    def test_rust_kernel_change_runs_host_and_boot(self):
        self.assertEqual(classify(["kernel/rust/src/lib.rs"]), {"host": True, "boot": True})

    def test_documentation_change_runs_nothing(self):
        self.assertEqual(classify(["AGENTS.md", "docs/VISION.md"]),
                         {"host": False, "boot": False})

    def test_host_tool_change_skips_boot(self):
        self.assertEqual(classify(["tools/test_ext4_writeback.py"]),
                         {"host": True, "boot": False})

    def test_qemu_tool_change_runs_boot(self):
        self.assertTrue(classify(["tools/qemu_init_test.py"])["boot"])

    def test_desktop_change_runs_boot(self):
        for path in ("desktop/src/input.rs", "tools/build_desktop.sh"):
            self.assertTrue(classify([path])["boot"], path)

    def test_workflow_change_runs_everything(self):
        self.assertEqual(classify([".github/workflows/native-validation.yml"]),
                         {"host": True, "boot": True})


    def test_job_outputs_list_every_check(self):
        with TemporaryDirectory() as root:
            for paths, expected in [
                (["README.md"], {"host": "false", "boot": "false"}),
                (["tools/test_ext4_writeback.py"], {"host": "true", "boot": "false"}),
                (None, {"host": "true", "boot": "true"}),
            ]:
                out = Path(root) / "output"
                out.write_text("")
                with patch("ci_scope.changed_paths", return_value=paths):
                    self.assertEqual(main(["--github-output", str(out)]), 0)
                values = dict(line.split("=") for line in out.read_text().splitlines())
                self.assertEqual(values, expected)

    def test_init_boot_inputs_select_qemu(self):
        for path in ("tools/elf_images.py",
                     "tools/fixtures/fault_probe.rs", "tools/fixtures/sound_probe.rs", "tools/fixtures/thread_probe.rs", "tools/fixtures/narrow_program.rs",
                     "tools/fixtures/direct3d_probe.rs", "tools/make_windows_probe.sh", "tools/fixtures/init_probe.rs", "tools/fixtures/power_probe.rs", "tools/fixtures/save_probe.rs",
                     "tools/fixtures/interpreter_probe.rs",
                     "tools/fixtures/interpreter_probe.ld"):
            self.assertTrue(classify([path])["boot"], path)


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
            Path("kernel/old.rs").write_text("ret")
            git("add", ".")
            git("commit", "-qm", "base")
            before = git("rev-parse", "HEAD")
            git("mv", "kernel/old.rs", "notes.md")
            git("commit", "-qm", "move")
            Path("notes.md").write_text("ret\n")
            git("commit", "-qam", "docs")
            with patch.dict(os.environ, GITHUB_EVENT_NAME="push", PUSH_BEFORE=before):
                self.assertCountEqual(changed_paths(), ["kernel/old.rs", "notes.md"])
                self.assertTrue(classify(changed_paths())["boot"])
            with patch.dict(os.environ, GITHUB_EVENT_NAME="pull_request"):
                self.assertEqual(changed_paths(), ["notes.md"])
            with patch.dict(os.environ, GITHUB_EVENT_NAME="push", PUSH_BEFORE="0" * 40):
                self.assertIsNone(changed_paths())


if __name__ == "__main__":
    unittest.main(verbosity=2)
