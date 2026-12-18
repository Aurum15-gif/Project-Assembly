#!/usr/bin/env python3
"""Regression tests for the interactive QEMU runner's firmware handling."""
from __future__ import annotations

import json
import os
from pathlib import Path
import shutil
import signal
import subprocess
import time
import tempfile
import unittest

SOURCE_ROOT = Path(__file__).resolve().parents[1]


class InteractiveQemuRunnerTests(unittest.TestCase):
    def setUp(self) -> None:
        self.temporary = tempfile.TemporaryDirectory(prefix="project assembly runner ")
        self.root = Path(self.temporary.name) / "project checkout with spaces"
        (self.root / "tools").mkdir(parents=True)
        (self.root / "build" / "esp" / "EFI" / "BOOT").mkdir(parents=True)
        (self.root / "build" / "esp" / "EFI" / "PROJECT").mkdir(parents=True)
        shutil.copy2(SOURCE_ROOT / "tools" / "run_qemu.sh", self.root / "tools" / "run_qemu.sh")
        shutil.copy2(SOURCE_ROOT / "tools" / "ovmf_firmware.py", self.root / "tools" / "ovmf_firmware.py")
        self.runner = self.root / "tools" / "run_qemu.sh"
        self.runner.chmod(0o755)
        (self.root / "build" / "esp" / "EFI" / "BOOT" / "BOOTX64.EFI").write_bytes(b"loader")
        (self.root / "build" / "esp" / "EFI" / "PROJECT" / "KERNEL.BIN").write_bytes(b"kernel")

        self.bin_dir = Path(self.temporary.name) / "fake bin"
        self.bin_dir.mkdir()
        self.capture = Path(self.temporary.name) / "qemu-capture.json"
        fake_qemu = self.bin_dir / "qemu-system-x86_64"
        fake_qemu.write_text(
            "#!/usr/bin/env python3\n"
            "import json, os, pathlib, sys, time\n"
            "drives = [arg for arg in sys.argv[1:] if arg.startswith('if=pflash,')]\n"
            "vars_drive = next(arg for arg in drives if 'readonly=on' not in arg)\n"
            "vars_path = pathlib.Path(vars_drive.split('file=', 1)[1])\n"
            "code_drive = next(arg for arg in drives if 'readonly=on' in arg)\n"
            "payload = {'args': sys.argv[1:], 'vars_path': str(vars_path), 'vars_exists': vars_path.is_file(), 'vars_bytes': vars_path.read_bytes().decode('latin1'), 'code_drive': code_drive}\n"
            "pathlib.Path(os.environ['QEMU_CAPTURE']).write_text(json.dumps(payload), encoding='utf-8')\n"
            "time.sleep(float(os.environ.get('QEMU_SLEEP', '0')))\n"
            "sys.exit(int(os.environ.get('QEMU_EXIT', '0')))\n",
            encoding="utf-8",
        )
        fake_qemu.chmod(0o755)

        self.code = Path(self.temporary.name) / "firmware files" / "OVMF_CODE.fd"
        self.variables = Path(self.temporary.name) / "firmware files" / "OVMF_VARS.fd"
        self.code.parent.mkdir()
        self.code.write_bytes(b"immutable-code-image")
        self.variables.write_bytes(b"initial-variable-store")
        self.legacy_overlay = self.root / "build" / "OVMF_VARS.fd"
        self.legacy_overlay.write_bytes(b"pre-existing-user-data")

    def tearDown(self) -> None:
        self.temporary.cleanup()

    def _run(self, *, code: Path | None = None, variables: Path | None = None, qemu_exit: int = 0):
        env = dict(os.environ)
        env["PATH"] = f"{self.bin_dir}{os.pathsep}{env.get('PATH', '')}"
        env["QEMU_CAPTURE"] = str(self.capture)
        env["QEMU_EXIT"] = str(qemu_exit)
        if code is not None:
            env["OVMF_CODE"] = str(code)
        else:
            env.pop("OVMF_CODE", None)
        if variables is not None:
            env["OVMF_VARS"] = str(variables)
        else:
            env.pop("OVMF_VARS", None)
        return subprocess.run(
            [str(self.runner)],
            cwd=self.root,
            env=env,
            text=True,
            capture_output=True,
            timeout=10,
            check=False,
        )

    def test_resolves_paths_with_spaces_and_uses_private_vars_overlay(self) -> None:
        original_vars = self.variables.read_bytes()
        original_legacy = self.legacy_overlay.read_bytes()

        result = self._run(code=self.code, variables=self.variables)

        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
        payload = json.loads(self.capture.read_text(encoding="utf-8"))
        overlay = Path(payload["vars_path"])
        self.assertTrue(payload["vars_exists"])
        self.assertEqual(payload["vars_bytes"].encode("latin1"), original_vars)
        drive_values = [
            payload["args"][index + 1]
            for index, argument in enumerate(payload["args"][:-1])
            if argument == "-drive"
        ]
        self.assertTrue(any(str(overlay) in drive and "readonly=on" not in drive for drive in drive_values))
        self.assertIn(str(self.code), payload["code_drive"])
        self.assertFalse(overlay.exists(), "private overlay should be removed after QEMU exits")
        self.assertFalse(overlay.parent.exists(), "private overlay directory should be removed")
        self.assertEqual(self.variables.read_bytes(), original_vars)
        self.assertEqual(self.legacy_overlay.read_bytes(), original_legacy)

    def test_hard_link_alias_is_rejected_before_qemu_launch(self) -> None:
        alias = Path(self.temporary.name) / "firmware files" / "OVMF_VARS-hardlink.fd"
        os.link(self.code, alias)

        result = self._run(code=self.code, variables=alias)

        self.assertEqual(result.returncode, 2, result.stdout + result.stderr)
        self.assertIn("must be different files", result.stderr)
        self.assertFalse(self.capture.exists(), "QEMU must not launch for an aliased pair")
        self.assertFalse(any((self.root / "build").glob(".ovmf-vars.*")))
        self.assertEqual(self.legacy_overlay.read_bytes(), b"pre-existing-user-data")

    def test_partial_explicit_configuration_is_rejected_without_fallback(self) -> None:
        result = self._run(code=self.code, variables=None)

        self.assertEqual(result.returncode, 2, result.stdout + result.stderr)
        self.assertIn("must be configured together", result.stderr)
        self.assertFalse(self.capture.exists())

    def test_overlay_is_removed_when_qemu_exits_with_failure(self) -> None:
        result = self._run(code=self.code, variables=self.variables, qemu_exit=23)

        self.assertEqual(result.returncode, 23, result.stdout + result.stderr)
        payload = json.loads(self.capture.read_text(encoding="utf-8"))
        overlay = Path(payload["vars_path"])
        self.assertFalse(overlay.exists())
        self.assertFalse(overlay.parent.exists())
        self.assertEqual(self.variables.read_bytes(), b"initial-variable-store")

    def test_overlay_is_removed_when_runner_receives_termination_signal(self) -> None:
        env = dict(os.environ)
        env["PATH"] = f"{self.bin_dir}{os.pathsep}{env.get('PATH', '')}"
        env["QEMU_CAPTURE"] = str(self.capture)
        env["QEMU_SLEEP"] = "30"
        env["OVMF_CODE"] = str(self.code)
        env["OVMF_VARS"] = str(self.variables)
        process = subprocess.Popen(
            [str(self.runner)],
            cwd=self.root,
            env=env,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True,
            start_new_session=True,
        )
        try:
            deadline = time.monotonic() + 5
            while not self.capture.exists() and time.monotonic() < deadline:
                if process.poll() is not None:
                    break
                time.sleep(0.02)
            self.assertTrue(self.capture.exists(), "fake QEMU did not reach its firmware launch")
            payload = json.loads(self.capture.read_text(encoding="utf-8"))
            overlay = Path(payload["vars_path"])
            self.assertTrue(overlay.is_file())
            os.killpg(process.pid, signal.SIGTERM)
            stdout, stderr = process.communicate(timeout=10)
            self.assertNotEqual(process.returncode, 0, stdout + stderr)
            self.assertFalse(overlay.exists())
            self.assertFalse(overlay.parent.exists())
            self.assertEqual(self.variables.read_bytes(), b"initial-variable-store")
            self.assertEqual(self.legacy_overlay.read_bytes(), b"pre-existing-user-data")
        finally:
            if process.poll() is None:
                os.killpg(process.pid, signal.SIGKILL)
                process.communicate(timeout=5)


if __name__ == "__main__":
    unittest.main(verbosity=2)
