#!/usr/bin/env python3
"""Unit tests for native-build and VM prerequisite reporting."""
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch

from check_environment import inspect_environment


class EnvironmentReportTests(unittest.TestCase):
    def test_complete_toolchain_and_firmware_are_ready(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            code = Path(temporary) / "OVMF_CODE.fd"
            variables = Path(temporary) / "OVMF_VARS.fd"
            code.write_bytes(b"code")
            variables.write_bytes(b"vars")
            env = {"OVMF_CODE": str(code), "OVMF_VARS": str(variables)}
            with patch("check_environment.shutil.which", side_effect=lambda name: f"/tools/{name}"):
                rows, build_ready, vm_ready = inspect_environment(env)
        self.assertTrue(build_ready)
        self.assertTrue(vm_ready)
        self.assertTrue(all(row[1] for row in rows))

    def test_missing_nasm_blocks_build_but_is_reported(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            code = Path(temporary) / "OVMF_CODE.fd"
            variables = Path(temporary) / "OVMF_VARS.fd"
            code.write_bytes(b"code")
            variables.write_bytes(b"vars")
            env = {"OVMF_CODE": str(code), "OVMF_VARS": str(variables)}
            with patch("check_environment.shutil.which", side_effect=lambda name: None if name == "nasm" else f"/tools/{name}"):
                rows, build_ready, vm_ready = inspect_environment(env)
        self.assertFalse(build_ready)
        self.assertTrue(vm_ready)
        self.assertIn(("nasm", False, "not found"), rows)

    def test_missing_ovmf_blocks_vm_only(self) -> None:
        with patch("check_environment.shutil.which", side_effect=lambda name: f"/tools/{name}"):
            rows, build_ready, vm_ready = inspect_environment({})
        self.assertTrue(build_ready)
        self.assertFalse(vm_ready)
        self.assertTrue(any(name == "OVMF_CODE" and not ready for name, ready, _ in rows))


if __name__ == "__main__":
    unittest.main(verbosity=2)
