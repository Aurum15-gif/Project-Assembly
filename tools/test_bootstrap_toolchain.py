#!/usr/bin/env python3
"""Regression tests for the explicit, non-destructive toolchain bootstrap."""
from pathlib import Path
import os
import subprocess
import tempfile
import unittest

ROOT = Path(__file__).resolve().parents[1]
SCRIPT = ROOT / "tools" / "bootstrap_toolchain.sh"


class BootstrapToolchainTests(unittest.TestCase):
    def _fake_apt(self, directory: Path, exit_code: int = 0) -> Path:
        log = directory / "apt.log"
        executable = directory / "apt-get"
        executable.write_text(
            "#!/bin/sh\n"
            f"printf '%s\\n' \"$*\" >> '{log}'\n"
            f"exit {exit_code}\n",
            encoding="utf-8",
        )
        executable.chmod(0o755)
        return log

    def test_default_mode_only_prints_install_instructions(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            directory = Path(temporary)
            log = self._fake_apt(directory)
            env = dict(os.environ, PATH=f"{directory}:{os.environ['PATH']}")
            result = subprocess.run([str(SCRIPT)], text=True, capture_output=True, env=env)
            self.assertEqual(result.returncode, 0, result.stderr)
            self.assertIn("No changes made", result.stdout)
            self.assertIn("nasm", result.stdout)
            self.assertFalse(log.exists())

    def test_apply_refreshes_indexes_before_installing(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            directory = Path(temporary)
            log = self._fake_apt(directory)
            env = dict(os.environ, PATH=f"{directory}:{os.environ['PATH']}")
            result = subprocess.run([str(SCRIPT), "--apply"], text=True, capture_output=True, env=env)
            self.assertEqual(result.returncode, 0, result.stderr)
            calls = log.read_text(encoding="utf-8").splitlines()
            self.assertEqual(calls[0], "update")
            self.assertTrue(calls[1].startswith("install -y --no-install-recommends"))
            self.assertIn("nasm", calls[1])
            self.assertIn("qemu-system-x86", calls[1])
            self.assertIn("ovmf", calls[1])

    def test_failed_package_refresh_does_not_attempt_install(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            directory = Path(temporary)
            log = self._fake_apt(directory, exit_code=17)
            env = dict(os.environ, PATH=f"{directory}:{os.environ['PATH']}")
            result = subprocess.run([str(SCRIPT), "--apply"], text=True, capture_output=True, env=env)
            self.assertEqual(result.returncode, 3)
            self.assertEqual(log.read_text(encoding="utf-8").splitlines(), ["update"])
            self.assertIn("no packages were installed", result.stderr)


if __name__ == "__main__":
    unittest.main(verbosity=2)
