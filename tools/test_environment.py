#!/usr/bin/env python3
"""Unit tests for native-build and VM prerequisite reporting."""
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch

import check_environment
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
        nasm = next(row for row in rows if row[0] == "nasm")
        self.assertFalse(nasm[1])
        self.assertIn("Debian package: nasm", nasm[2])

    def test_missing_ovmf_blocks_vm_only(self) -> None:
        with patch("check_environment.shutil.which", side_effect=lambda name: f"/tools/{name}"):
            rows, build_ready, vm_ready = inspect_environment({})
        self.assertTrue(build_ready)
        self.assertFalse(vm_ready)
        self.assertTrue(any(name == "OVMF_CODE" and not ready for name, ready, _ in rows))

    def test_standard_firmware_paths_are_discovered(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            code = Path(temporary) / "code.fd"
            variables = Path(temporary) / "vars.fd"
            code.write_bytes(b"code")
            variables.write_bytes(b"vars")
            with (
                patch("check_environment.shutil.which", side_effect=lambda name: f"/tools/{name}"),
                patch.object(check_environment, "OVMF_CODE_CANDIDATES", (code,)),
                patch.object(check_environment, "OVMF_VARS_CANDIDATES", (variables,)),
            ):
                rows, build_ready, vm_ready = inspect_environment({})
        self.assertTrue(build_ready)
        self.assertTrue(vm_ready)
        self.assertIn(("OVMF_CODE", True, str(code)), rows)
        self.assertIn(("OVMF_VARS", True, str(variables)), rows)

    def test_invalid_explicit_firmware_path_is_not_silently_overridden(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            fallback = Path(temporary) / "fallback.fd"
            fallback.write_bytes(b"firmware")
            with (
                patch("check_environment.shutil.which", side_effect=lambda name: f"/tools/{name}"),
                patch.object(check_environment, "OVMF_CODE_CANDIDATES", (fallback,)),
            ):
                rows, build_ready, vm_ready = inspect_environment({"OVMF_CODE": "/missing/OVMF_CODE.fd"})
        self.assertTrue(build_ready)
        self.assertFalse(vm_ready)
        detail = next(detail for name, _, detail in rows if name == "OVMF_CODE")
        self.assertIn("configured path is not a readable file", detail)


if __name__ == "__main__":
    unittest.main(verbosity=2)
