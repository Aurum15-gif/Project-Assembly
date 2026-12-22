#!/usr/bin/env python3
"""Unit tests for native-build and VM prerequisite reporting."""
from contextlib import redirect_stdout
from io import StringIO
from pathlib import Path
import sys
import tempfile
import unittest
from unittest.mock import patch

import check_environment
import ovmf_firmware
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

    def test_a_missing_linker_blocks_only_the_build(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            code = Path(temporary) / "OVMF_CODE.fd"
            variables = Path(temporary) / "OVMF_VARS.fd"
            code.write_bytes(b"code")
            variables.write_bytes(b"vars")
            env = {"OVMF_CODE": str(code), "OVMF_VARS": str(variables)}
            with patch("check_environment.shutil.which", side_effect=lambda name: None if name == "ld.lld" else f"/tools/{name}"):
                rows, build_ready, vm_ready = inspect_environment(env)
        self.assertFalse(build_ready)
        self.assertTrue(vm_ready)
        linker = next(row for row in rows if row[0] == "ld.lld")
        self.assertFalse(linker[1])
        self.assertIn("Debian package: lld", linker[2])

    def test_missing_ovmf_blocks_vm_only(self) -> None:
        # Keep the test deterministic on hosts and CI runners that have OVMF
        # installed in one of the resolver's standard locations.
        with (
            patch("check_environment.shutil.which", side_effect=lambda name: f"/tools/{name}"),
            patch.object(ovmf_firmware, "OVMF_FIRMWARE_PAIRS", ()),
        ):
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
                patch.object(ovmf_firmware, "OVMF_FIRMWARE_PAIRS", ((code, variables),)),
            ):
                rows, build_ready, vm_ready = inspect_environment({})
        self.assertTrue(build_ready)
        self.assertTrue(vm_ready)
        self.assertIn(("OVMF_CODE", True, str(code)), rows)
        self.assertIn(("OVMF_VARS", True, str(variables)), rows)

    def test_invalid_explicit_firmware_path_is_not_silently_overridden(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            variables = Path(temporary) / "OVMF_VARS.fd"
            variables.write_bytes(b"vars")
            with patch("check_environment.shutil.which", side_effect=lambda name: f"/tools/{name}"):
                rows, build_ready, vm_ready = inspect_environment({
                    "OVMF_CODE": "/missing/OVMF_CODE.fd",
                    "OVMF_VARS": str(variables),
                })
        self.assertTrue(build_ready)
        self.assertFalse(vm_ready)
        detail = next(detail for name, _, detail in rows if name == "OVMF_CODE")
        self.assertIn("configured OVMF_CODE is not a readable, nonempty file", detail)


    def test_automatic_discovery_does_not_mix_firmware_variants(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            code_a = root / "variant-a" / "OVMF_CODE.fd"
            vars_a = root / "variant-a" / "OVMF_VARS.fd"
            code_b = root / "variant-b" / "OVMF_CODE_4M.fd"
            vars_b = root / "variant-b" / "OVMF_VARS_4M.fd"
            code_a.parent.mkdir()
            vars_b.parent.mkdir()
            code_a.write_bytes(b"code-a")
            vars_b.write_bytes(b"vars-b")
            with (
                patch("check_environment.shutil.which", side_effect=lambda name: f"/tools/{name}"),
                patch.object(ovmf_firmware, "OVMF_FIRMWARE_PAIRS", ((code_a, vars_a), (code_b, vars_b))),
            ):
                rows, build_ready, vm_ready = inspect_environment({})
        self.assertTrue(build_ready)
        self.assertFalse(vm_ready)
        self.assertFalse(next(row for row in rows if row[0] == "OVMF_CODE")[1])
        self.assertFalse(next(row for row in rows if row[0] == "OVMF_VARS")[1])

    def test_partial_explicit_firmware_configuration_is_rejected(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            code = Path(temporary) / "OVMF_CODE.fd"
            code.write_bytes(b"code")
            with patch("check_environment.shutil.which", side_effect=lambda name: f"/tools/{name}"):
                rows, build_ready, vm_ready = inspect_environment({"OVMF_CODE": str(code)})
        self.assertTrue(build_ready)
        self.assertFalse(vm_ready)
        detail = next(detail for name, _, detail in rows if name == "OVMF_CODE")
        self.assertIn("must be configured together", detail)

    def test_empty_explicit_firmware_file_is_rejected(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            code = Path(temporary) / "OVMF_CODE.fd"
            variables = Path(temporary) / "OVMF_VARS.fd"
            code.write_bytes(b"")
            variables.write_bytes(b"vars")
            with patch("check_environment.shutil.which", side_effect=lambda name: f"/tools/{name}"):
                rows, build_ready, vm_ready = inspect_environment({"OVMF_CODE": str(code), "OVMF_VARS": str(variables)})
        self.assertTrue(build_ready)
        self.assertFalse(vm_ready)
        detail = next(detail for name, _, detail in rows if name == "OVMF_CODE")
        self.assertIn("nonempty", detail)

    def test_blocked_report_recommends_guarded_bootstrap(self) -> None:
        output = StringIO()
        with (
            patch("check_environment.inspect_environment", return_value=([], False, False)),
            patch.object(sys, "argv", ["check_environment.py"]),
            redirect_stdout(output),
        ):
            result = check_environment.main()
        self.assertEqual(result, 0)
        self.assertIn("sudo tools/bootstrap_toolchain.sh --apply", output.getvalue())
        self.assertNotIn("apt-get install", output.getvalue())


if __name__ == "__main__":
    unittest.main(verbosity=2)
