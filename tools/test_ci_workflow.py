#!/usr/bin/env python3
"""Guard the native-validation workflow against losing critical build gates."""
from __future__ import annotations

import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
WORKFLOW = ROOT / ".github" / "workflows" / "native-validation.yml"


class NativeValidationWorkflowTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        cls.source = WORKFLOW.read_text(encoding="utf-8")
        cls.bootstrap = (ROOT / "tools" / "bootstrap_toolchain.sh").read_text(encoding="utf-8")

    def test_workflow_has_automatic_and_manual_triggers(self) -> None:
        for trigger in ("  push:", "  pull_request:", "  workflow_dispatch:"):
            with self.subTest(trigger=trigger):
                self.assertIn(trigger, self.source)

    def test_workflow_installs_native_and_vm_prerequisites(self) -> None:
        install_step = self.source.split("      - name: Install native toolchain and VM firmware", 1)[1].split("      - name:", 1)[0]
        self.assertIn("sudo env APT_ACQUIRE_TIMEOUT=30 tools/bootstrap_toolchain.sh --apply", install_step)
        for package in ("make", "nasm", "qemu-system-x86", "ovmf", "python3"):
            with self.subTest(package=package):
                self.assertIn(package, self.bootstrap)
        self.assertIn("PACKAGES+=(lld)", self.bootstrap)

    def test_workflow_does_not_bypass_guarded_package_preflight(self) -> None:
        self.assertNotIn("apt-get update", self.source)
        self.assertNotIn("apt-get install", self.source)
        self.assertIn("apt-cache policy", self.bootstrap)
        self.assertIn("Acquire::Retries=0", self.bootstrap)

    def test_workflow_runs_all_bounded_host_validation_groups(self) -> None:
        for target in ("check-audit", "check-boot", "check-build-transaction", "check-firmware", "check-memory"):
            with self.subTest(target=target):
                self.assertIn(f"run: make {target}", self.source)

    def test_workflow_runs_real_build_and_ovmf_boot_gate(self) -> None:
        self.assertIn("run: make native-build", self.source)
        self.assertNotIn("run: make build", self.source)
        self.assertIn("python3 tools/qemu_boot_test.py --timeout 90", self.source)

    def test_native_build_target_avoids_repeating_host_test_groups(self) -> None:
        makefile = (ROOT / "Makefile").read_text(encoding="utf-8")
        self.assertIn("build: check\n\t$(MAKE) native-build", makefile)
        self.assertIn("native-build:\n\t./build.sh", makefile)

    def test_diagnostics_are_uploaded_even_after_failure(self) -> None:
        self.assertIn("if: always()", self.source)
        self.assertIn("uses: actions/upload-artifact@v4", self.source)
        self.assertIn("build/boot-test.serial.log", self.source)
        self.assertIn("build/boot-test.qemu.stderr.log", self.source)

    def test_workflow_does_not_target_physical_disks(self) -> None:
        forbidden = ("/dev/sd", "/dev/nvme", "mkfs.", "dd if=")
        for token in forbidden:
            with self.subTest(token=token):
                self.assertNotIn(token, self.source)


if __name__ == "__main__":
    unittest.main(verbosity=2)
