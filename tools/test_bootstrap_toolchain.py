#!/usr/bin/env python3
"""Regression tests for the explicit, non-destructive toolchain bootstrap."""
from pathlib import Path
import os
import shutil
import subprocess
import tempfile
import unittest

ROOT = Path(__file__).resolve().parents[1]
SCRIPT = ROOT / "tools" / "bootstrap_toolchain.sh"


@unittest.skipUnless(
    Path("/etc/debian_version").is_file(),
    "bootstrap_toolchain.sh only supports Debian/Ubuntu package environments",
)
class BootstrapToolchainTests(unittest.TestCase):
    PACKAGES = ("make", "nasm", "qemu-system-x86", "ovmf", "python3")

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

    def _fake_apt_cache(self, directory: Path, *, missing=(), exit_code=0) -> Path:
        log = directory / "apt-cache.log"
        executable = directory / "apt-cache"
        rows = []
        for package in self.PACKAGES:
            candidate = "(none)" if package in set(missing) else "1.2.3"
            rows.extend((f"{package}:", "  Installed: (none)", f"  Candidate: {candidate}"))
        executable.write_text(
            "#!/bin/sh\n"
            f"printf '%s\\n' \"$*\" >> '{log}'\n"
            f"cat <<'POLICY'\n{chr(10).join(rows)}\nPOLICY\n"
            f"exit {exit_code}\n",
            encoding="utf-8",
        )
        executable.chmod(0o755)
        return log

    def _run(self, directory: Path, extra_env=None):
        env = dict(os.environ, PATH=f"{directory}:{os.environ['PATH']}")
        if extra_env:
            env.update(extra_env)

        command = [str(SCRIPT), "--apply"]
        run_env = env
        if os.geteuid() != 0:
            sudo = shutil.which("sudo", path=os.environ.get("PATH"))
            if sudo is None:
                self.skipTest("bootstrap --apply tests require root or passwordless sudo")
            probe = subprocess.run([sudo, "-n", "true"], text=True, capture_output=True)
            if probe.returncode != 0:
                self.skipTest("bootstrap --apply tests require root or passwordless sudo")
            root_env = [f"PATH={env['PATH']}"]
            if "APT_ACQUIRE_TIMEOUT" in env:
                root_env.append(f"APT_ACQUIRE_TIMEOUT={env['APT_ACQUIRE_TIMEOUT']}")
            command = [sudo, "-n", "env", *root_env, str(SCRIPT), "--apply"]
            run_env = os.environ.copy()

        return subprocess.run(command, text=True, capture_output=True, env=run_env)

    def test_default_mode_only_prints_install_instructions(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            directory = Path(temporary)
            log = self._fake_apt(directory)
            env = dict(os.environ, PATH=f"{directory}:{os.environ['PATH']}")
            result = subprocess.run([str(SCRIPT)], text=True, capture_output=True, env=env)
            self.assertEqual(result.returncode, 0, result.stderr)
            self.assertIn("No changes made", result.stdout)
            self.assertIn("sudo tools/bootstrap_toolchain.sh --apply", result.stdout)
            self.assertNotIn("sudo apt-get update", result.stdout)
            self.assertIn("nasm", result.stdout)
            self.assertFalse(log.exists())

    def test_apply_refreshes_indexes_checks_candidates_then_installs(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            directory = Path(temporary)
            apt_log = self._fake_apt(directory)
            cache_log = self._fake_apt_cache(directory)
            result = self._run(directory)
            self.assertEqual(result.returncode, 0, result.stderr)
            calls = apt_log.read_text(encoding="utf-8").splitlines()
            self.assertIn("Acquire::Retries=0", calls[0])
            self.assertIn("Acquire::http::Timeout=15", calls[0])
            self.assertIn("Acquire::https::Timeout=15", calls[0])
            self.assertTrue(calls[0].endswith("update"))
            self.assertTrue(calls[1].startswith("install -y --no-install-recommends"))
            self.assertIn("make", calls[1])
            self.assertIn("nasm", calls[1])
            self.assertIn("qemu-system-x86", calls[1])
            self.assertIn("ovmf", calls[1])
            self.assertIn("python3", calls[1])
            self.assertEqual(cache_log.read_text(encoding="utf-8").splitlines(), ["policy make nasm qemu-system-x86 ovmf python3"])
            self.assertIn("Verifying package candidates", result.stdout)

    def test_failed_package_refresh_does_not_query_or_install(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            directory = Path(temporary)
            apt_log = self._fake_apt(directory, exit_code=17)
            cache_log = self._fake_apt_cache(directory)
            result = self._run(directory)
            self.assertEqual(result.returncode, 3)
            calls = apt_log.read_text(encoding="utf-8").splitlines()
            self.assertEqual(len(calls), 1)
            self.assertTrue(calls[0].endswith("update"))
            self.assertFalse(cache_log.exists())
            self.assertIn("no packages were installed", result.stderr)

    def test_no_candidate_after_successful_update_skips_install(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            directory = Path(temporary)
            apt_log = self._fake_apt(directory)
            self._fake_apt_cache(directory, missing={"qemu-system-x86"})
            result = self._run(directory)
            self.assertEqual(result.returncode, 4)
            calls = apt_log.read_text(encoding="utf-8").splitlines()
            self.assertEqual(len(calls), 1)
            self.assertTrue(calls[0].endswith("update"))
            self.assertIn("No install candidate is available for qemu-system-x86", result.stderr)
            self.assertIn("no packages were installed", result.stderr)


    def test_invalid_acquire_timeout_stops_before_package_refresh(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            directory = Path(temporary)
            apt_log = self._fake_apt(directory)
            self._fake_apt_cache(directory)
            result = self._run(directory, {"APT_ACQUIRE_TIMEOUT": "0"})
            self.assertEqual(result.returncode, 2)
            self.assertFalse(apt_log.exists())
            self.assertIn("APT_ACQUIRE_TIMEOUT must be a positive integer", result.stderr)


    def test_apply_requires_root_before_package_refresh(self) -> None:
        if os.geteuid() == 0:
            self.skipTest("root cannot exercise the unprivileged apply guard")
        with tempfile.TemporaryDirectory() as temporary:
            directory = Path(temporary)
            apt_log = self._fake_apt(directory)
            env = dict(os.environ, PATH=f"{directory}:{os.environ['PATH']}")
            result = subprocess.run([str(SCRIPT), "--apply"], text=True, capture_output=True, env=env)
            self.assertEqual(result.returncode, 2)
            self.assertIn("Run with sudo:", result.stderr)
            self.assertFalse(apt_log.exists())

    def test_failed_package_candidate_query_skips_install(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            directory = Path(temporary)
            apt_log = self._fake_apt(directory)
            self._fake_apt_cache(directory, exit_code=19)
            result = self._run(directory)
            self.assertEqual(result.returncode, 4)
            calls = apt_log.read_text(encoding="utf-8").splitlines()
            self.assertEqual(len(calls), 1)
            self.assertTrue(calls[0].endswith("update"))
            self.assertIn("Could not query package candidates", result.stderr)


if __name__ == "__main__":
    unittest.main(verbosity=2)
