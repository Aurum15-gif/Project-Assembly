#!/usr/bin/env python3
"""Guard the native-validation workflow against losing critical build gates."""
from __future__ import annotations

import os
import subprocess
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
WORKFLOW = ROOT / ".github" / "workflows" / "native-validation.yml"
AUTO_MERGE_WORKFLOW = ROOT / ".github" / "workflows" / "auto-merge.yml"


class NativeValidationWorkflowTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        cls.source = WORKFLOW.read_text(encoding="utf-8")
        cls.auto_merge_source = AUTO_MERGE_WORKFLOW.read_text(encoding="utf-8")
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

    def test_workflow_runs_all_bounded_host_validation_groups_in_parallel(self) -> None:
        step = self.source.split("      - name: Run bounded host validation groups in parallel", 1)[1].split("      - name:", 1)[0]
        for target in ("check-audit", "check-boot", "check-build-transaction", "check-firmware", "check-memory"):
            with self.subTest(target=target):
                self.assertIn(f"run_group {target} &", step)
        for target, output in (
            ("check-audit", "audit"),
            ("check-boot", "boot_tests"),
            ("check-build-transaction", "build_transaction"),
            ("check-firmware", "firmware"),
            ("check-memory", "memory"),
        ):
            with self.subTest(target=target):
                self.assertIn(f"report_group {target} {output}", step)
        self.assertIn("wait \"$pids_audit\"", step)
        self.assertIn("wait \"$pids_memory\"", step)
        self.assertIn("exit \"$failed\"", step)

    def test_formal_job_caches_pinned_lean_toolchain_and_lake_dependencies(self) -> None:
        cache = self.source.split("      - name: Cache Lean toolchain and Lake dependencies", 1)[1].split("      - name:", 1)[0]
        self.assertIn("uses: actions/cache@v4", cache)
        self.assertIn("~/.elan/toolchains", cache)
        self.assertIn(".lake/packages", cache)
        self.assertIn("hashFiles('lean-toolchain')", cache)
        self.assertIn("hashFiles('lake-manifest.json')", cache)

    def test_every_run_reuses_checked_lean_modules_within_scope(self) -> None:
        import yaml

        steps = yaml.safe_load(self.source)["jobs"]["formal-verification"]["steps"]
        names = [step.get("name", "") for step in steps]
        scope = names.index("Select checks for this change")
        invalidate = names.index("Re-check modules whose certificates changed")
        build = names.index("Build formal model and audit theorem axioms")
        fixture = names.index("Verify rejection of an unchecked proof fixture")
        restores = [i for i, step in enumerate(steps) if str(step.get("uses", "")).startswith("actions/cache/restore@")]
        saves = [i for i, step in enumerate(steps) if str(step.get("uses", "")).startswith("actions/cache/save@")]
        self.assertEqual(len(restores), 1)
        self.assertEqual(len(saves), 1)
        restore, save = steps[restores[0]], steps[saves[0]]
        # Scope first; restore, then drop modules whose certificates changed, then build.
        self.assertLess(scope, restores[0])
        self.assertLess(restores[0], invalidate)
        self.assertLess(invalidate, build)
        self.assertIs(steps[build]["with"]["use-github-cache"], False)
        # Save only after the proof build and the negative fixture succeed.
        self.assertGreater(saves[0], fixture)
        for index in (restores[0], invalidate, build, fixture, saves[0]):
            self.assertEqual(steps[index].get("if"), "${{ steps.scope.outputs.lean == 'true' }}")
        for step in (restore, save):
            self.assertEqual(step["with"]["path"], ".lake/build")
            self.assertIn("${{ github.sha }}", step["with"]["key"])
        self.assertTrue(restore["with"]["key"].startswith(restore["with"]["restore-keys"].strip()))
        for step in steps:
            if step.get("uses") == "actions/cache@v4":
                self.assertNotIn(".lake/build", step["with"]["path"])

    def test_native_checks_follow_the_change_scope(self) -> None:
        import yaml

        job = yaml.safe_load(self.source)["jobs"]["native-build-and-boot"]
        steps = {step.get("id"): step for step in job["steps"] if step.get("id")}
        self.assertEqual(job["steps"][0]["with"]["fetch-depth"], 2)
        self.assertIn("ci_scope.py", steps["scope"]["run"])
        self.assertEqual(steps["host-validation"]["if"], "${{ steps.scope.outputs.host == 'true' }}")
        self.assertIn("steps.scope.outputs.boot == 'true'", steps["qemu-boot"]["if"])
        enforce = [step for step in job["steps"] if step.get("name") == "Enforce required native validation outcomes"][0]
        self.assertEqual(enforce["env"]["NATIVE_SCOPE_HOST"], "${{ steps.scope.outputs.host }}")
        self.assertEqual(enforce["env"]["NATIVE_SCOPE_BOOT"], "${{ steps.scope.outputs.boot }}")

    def test_binding_only_host_step_propagates_verifier_status(self):
        import yaml

        steps = yaml.safe_load(self.source)["jobs"]["native-build-and-boot"]["steps"]
        host = next(step for step in steps if step.get("id") == "host-validation")
        self.assertEqual(host["env"]["BINDING_ONLY"], "${{ steps.scope.outputs.binding_only }}")
        with tempfile.TemporaryDirectory() as root:
            tools = Path(root) / "tools"
            tools.mkdir()
            output = Path(root) / "outputs"
            env = dict(os.environ, RUNNER_TEMP=root, BINDING_ONLY="true", GITHUB_OUTPUT=str(output))
            for code in (0, 17):
                output.write_text("")
                (tools / "test_artifact_verifier.py").write_text(f"raise SystemExit({code})")
                result = subprocess.run(["bash", "-eo", "pipefail", "-c", host["run"]],
                                        env=env, cwd=root, capture_output=True)
                self.assertEqual(result.returncode, code, result.stderr)
                self.assertCountEqual(output.read_text().splitlines(), [
                    f"{name}=skipped" for name in
                    ("audit", "boot_tests", "build_transaction", "firmware", "memory")
                ])

    def test_newer_pushes_cancel_obsolete_native_validation(self) -> None:
        self.assertIn("group: ${{ github.workflow }}-${{ github.event.pull_request.number || github.ref }}", self.source)
        self.assertIn("cancel-in-progress: true", self.source)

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
        for artifact in (
            "build/boot-test.qemu.stderr.log",
            "build/nmi-test.serial.log",
            "build/nmi-test.qemu.stderr.log",
            "build/mce-test.serial.log",
            "build/mce-test.qemu.stderr.log",
            "build/double-fault-test.serial.log",
            "build/double-fault-test.qemu.stderr.log",
            "build/debian-test.serial.log",
            "build/debian-test.qemu.stderr.log",
            "build/user-write-return-test.serial.log",
            "build/user-write-return-test.qemu.stderr.log",
            "build/user-exit-status-test.serial.log",
            "build/user-exit-status-test.qemu.stderr.log",
        ):
            self.assertIn(artifact, self.source)

    def test_always_run_report_captures_every_gate_outcome(self) -> None:
        report_step = self.source.split("      - name: Collect native validation report", 1)[1].split("      - name:", 1)[0]
        self.assertIn("if: always() && (steps.scope.outputs.host == 'true' || steps.scope.outputs.boot == 'true')", report_step)
        for step_id in ("bootstrap", "doctor", "native-build", "qemu-boot",
                         "qemu-user-write-return-test", "qemu-user-exit-status-test",
                         "qemu-nmi-test", "qemu-mce-test", "qemu-double-fault-test", "debian-test"):
            with self.subTest(step_id=step_id):
                self.assertIn(f"steps.{step_id}.outcome", report_step)
        for output in ("audit", "boot_tests", "build_transaction", "firmware", "memory"):
            with self.subTest(output=output):
                self.assertIn(f"steps.host-validation.outputs.{output}", report_step)
        self.assertIn("tools/native_validation_report.py", report_step)

    def test_uploaded_diagnostics_include_bootstrap_summary_and_kernel_maps(self) -> None:
        upload_step = self.source.split("      - name: Upload build and boot diagnostics", 1)[1]
        for artifact in (
            "build/native-validation-report.json",
            "build/native-validation-report.md",
            "build/esp/EFI/PROJECT/APTRAMP.BIN",
            "build/kernel.map",
            "build/kernel-reloc.elf",
            "build/kernel-reloc.map",
        ):
            with self.subTest(artifact=artifact):
                self.assertIn(artifact, upload_step)
        self.assertIn("if: always() && (steps.scope.outputs.host == 'true' || steps.scope.outputs.boot == 'true')", upload_step)

    def test_native_build_is_attempted_even_when_host_validation_fails(self) -> None:
        for step_name in (
            "Install native toolchain and VM firmware",
            "Report toolchain readiness",
            "Run bounded host validation groups in parallel",
        ):
            step = self.source.split(f"      - name: {step_name}", 1)[1].split("      - name:", 1)[0]
            with self.subTest(step=step_name):
                self.assertIn("continue-on-error: true", step)

        build_start = self.source.index("      - name: Assemble and link UEFI loader and kernel")
        host_start = self.source.index("      - name: Run bounded host validation groups in parallel")
        self.assertLess(build_start, host_start)
        build_step = self.source.split(
            "      - name: Assemble and link UEFI loader and kernel", 1
        )[1].split("      - name:", 1)[0]
        for name in ("bootstrap", "doctor", "native-build"):
            step_body = self.source.split(f"        id: {name}\n", 1)[1].split("      - name:", 1)[0]
            self.assertIn("if: ${{ !cancelled() && (steps.scope.outputs.host == 'true' || steps.scope.outputs.boot == 'true') }}", step_body)
        self.assertIn("continue-on-error: true", build_step)

    def test_qemu_runs_only_after_a_successful_native_build(self) -> None:
        qemu_step = self.source.split("      - name: Boot the generated image in QEMU with OVMF", 1)[1].split("      - name:", 1)[0]
        self.assertIn("if: ${{ !cancelled() && steps.native-build.outcome == 'success' && steps.scope.outputs.boot == 'true' }}", qemu_step)
        self.assertIn("continue-on-error: true", qemu_step)
        # M470: the boot step also starts a probe executable as /init.
        self.assertIn("python3 tools/qemu_init_test.py --timeout 90", qemu_step)

    def test_qemu_user_write_return_negative_test_runs_after_normal_qemu_boot(self) -> None:
        step = self.source.split(
            "      - name: Verify a bad CPL3 write return traps before process exit", 1
        )[1].split("      - name:", 1)[0]
        self.assertIn("id: qemu-user-write-return-test", step)
        self.assertIn("steps.qemu-boot.outcome == 'success'", step)
        self.assertIn("python3 tools/qemu_user_write_return_test.py --timeout 90", step)
        self.assertIn("continue-on-error: true", step)

    def test_qemu_user_exit_status_negative_test_runs_after_normal_qemu_boot(self) -> None:
        step = self.source.split(
            "      - name: Verify an invalid CPL3 exit status is rejected", 1
        )[1].split("      - name:", 1)[0]
        self.assertIn("id: qemu-user-exit-status-test", step)
        self.assertIn("steps.qemu-boot.outcome == 'success'", step)
        self.assertIn("python3 tools/qemu_user_exit_status_test.py --timeout 90", step)
        self.assertIn("continue-on-error: true", step)

    def test_qemu_nmi_delivery_test_runs_only_after_normal_qemu_boot(self) -> None:
        nmi_step = self.source.split("      - name: Inject NMI after readiness and verify fatal vector-2 delivery", 1)[1].split("      - name:", 1)[0]
        self.assertIn("id: qemu-nmi-test", nmi_step)
        self.assertIn("steps.qemu-boot.outcome == 'success'", nmi_step)
        self.assertIn("python3 tools/qemu_fault_delivery_test.py --timeout 90", nmi_step)
        self.assertIn("continue-on-error: true", nmi_step)

    def test_qemu_double_fault_delivery_test_runs_only_after_normal_qemu_boot(self) -> None:
        step = self.source.split("      - name: Generate a double fault after readiness and verify vector-8 IST1 delivery", 1)[1].split("      - name:", 1)[0]
        self.assertIn("id: qemu-double-fault-test", step)
        self.assertIn("steps.qemu-boot.outcome == 'success'", step)
        self.assertIn("python3 tools/qemu_double_fault_delivery_test.py --timeout 90", step)
        self.assertIn("continue-on-error: true", step)

    def test_qemu_mce_delivery_test_runs_only_after_normal_qemu_boot(self) -> None:
        mce_step = self.source.split("      - name: Inject machine check after readiness and verify fatal vector-18 delivery", 1)[1].split("      - name:", 1)[0]
        self.assertIn("id: qemu-mce-test", mce_step)
        self.assertIn("steps.qemu-boot.outcome == 'success'", mce_step)
        self.assertIn("python3 tools/qemu_mce_delivery_test.py --timeout 90", mce_step)
        self.assertIn("continue-on-error: true", mce_step)

    def test_debian_stage7_diagnostic_uses_guarded_fixture_bootstrap(self) -> None:
        step = self.source.split(
            "      - name: Measure Debian login-shell baseline (opt-in)", 1
        )[1].split("      - name:", 1)[0]
        self.assertIn("id: debian-test", step)
        self.assertIn("vars.PA_DEBIAN_IMAGE != ''", step)
        self.assertIn("vars.PA_BUILD_DEBIAN_FIXTURE == 'true'", step)
        self.assertIn("m595/debian-login-shell-baseline", step)
        self.assertIn("m596/certify-elf64-interpreter-rejection", step)
        self.assertIn("m597/plan-pie-dynamic-images", step)
        self.assertIn("BOOTSTRAP_INCLUDE_DEBIAN_FIXTURE=1 tools/bootstrap_toolchain.sh --apply", step)
        self.assertIn("sudo make debian-fixture", step)
        self.assertIn('python3 tools/qemu_debian_test.py --image "$PA_DEBIAN_IMAGE" --timeout 180', step)
        self.assertIn("continue-on-error: true", step)

    def test_final_gate_aggregates_outcomes_after_diagnostics_are_uploaded(self) -> None:
        upload_pos = self.source.index("      - name: Upload build and boot diagnostics")
        enforce_pos = self.source.index("      - name: Enforce required native validation outcomes")
        self.assertGreater(enforce_pos, upload_pos)
        gate = self.source[enforce_pos:]
        self.assertIn("if: always()", gate)
        self.assertIn("run: python3 tools/check_ci_outcomes.py", gate)
        for step_id in ("bootstrap", "doctor", "native-build", "qemu-boot",
                         "qemu-user-write-return-test", "qemu-user-exit-status-test",
                         "qemu-nmi-test", "qemu-mce-test"):
            with self.subTest(step_id=step_id):
                self.assertIn(f"steps.{step_id}.outcome", gate)
        for output in ("audit", "boot_tests", "build_transaction", "firmware", "memory"):
            with self.subTest(output=output):
                self.assertIn(f"steps.host-validation.outputs.{output}", gate)

    def test_workflow_does_not_target_physical_disks(self) -> None:
        forbidden = ("/dev/sd", "/dev/nvme", "mkfs.", "dd if=")
        for token in forbidden:
            with self.subTest(token=token):
                self.assertNotIn(token, self.source)

    def test_standard_check_executes_formal_build_and_propagates_failure(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            fake_lake = Path(directory) / "lake"
            call_log = Path(directory) / "lake-args.txt"
            stubs = Path(directory) / "stub-prerequisites.mk"
            fake_lake.write_text(
                "#!/bin/sh\nprintf '%s\\n' \"$*\" > \"$LAKE_CALL_LOG\"\n"
                "exit \"$LAKE_EXIT\"\n",
                encoding="utf-8",
            )
            fake_lake.chmod(0o755)
            stubs.write_text(
                ".PHONY: check-audit check-boot check-build-transaction "
                "check-firmware check-memory\n"
                "check-audit check-boot check-build-transaction "
                "check-firmware check-memory:\n\t@:\n",
                encoding="utf-8",
            )
            environment = os.environ.copy()
            environment["PATH"] = directory + os.pathsep + environment.get("PATH", "")
            environment["LAKE_CALL_LOG"] = str(call_log)
            environment["LAKE_EXIT"] = "17"
            result = subprocess.run(
                ["make", "--no-print-directory", "-f", str(ROOT / "Makefile"),
                 "-f", str(stubs), "check"],
                cwd=ROOT, env=environment, capture_output=True, text=True, check=False,
            )
            self.assertNotEqual(result.returncode, 0, result.stdout + result.stderr)
            self.assertEqual(call_log.read_text(encoding="utf-8").strip(),
                             "build --wfail ProjectAssembly")

    def test_formal_check_runs_unchecked_proof_fixture_after_build(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            fake_lake = Path(directory) / "lake"
            fake_python = Path(directory) / "python3"
            call_log = Path(directory) / "commands.txt"
            fake_lake.write_text(
                "#!/bin/sh\nprintf 'lake %s\\n' \"$*\" >> \"$FORMAL_CALL_LOG\"\n",
                encoding="utf-8",
            )
            fake_python.write_text(
                "#!/bin/sh\nprintf 'python3 %s\\n' \"$*\" >> \"$FORMAL_CALL_LOG\"\n",
                encoding="utf-8",
            )
            fake_lake.chmod(0o755)
            fake_python.chmod(0o755)
            environment = os.environ.copy()
            environment["PATH"] = directory + os.pathsep + environment.get("PATH", "")
            environment["FORMAL_CALL_LOG"] = str(call_log)
            result = subprocess.run(
                ["make", "--no-print-directory", "-f", str(ROOT / "Makefile"),
                 "formal-check"],
                cwd=ROOT, env=environment, capture_output=True, text=True, check=False,
            )
            self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
            self.assertEqual(
                call_log.read_text(encoding="utf-8").splitlines(),
                ["lake build --wfail ProjectAssembly", "python3 tools/formal_audit_fixture.py"],
            )

    def test_formal_project_root_imports_ext4_dirent_and_sources_have_no_shortcuts(self) -> None:
        root_source = (ROOT / "formal" / "ProjectAssembly.lean").read_text(encoding="utf-8")
        self.assertIn("import ProjectAssembly.Ext4Dirent", root_source)
        formal_sources = (
            ROOT / "formal" / "ProjectAssembly" / "Ext4Reclaim.lean",
            ROOT / "formal" / "ProjectAssembly" / "Ext4Dirent.lean",
        )
        for path in formal_sources:
            source = path.read_text(encoding="utf-8").lower()
            for forbidden in ("sorry", "admit", "native_decide"):
                with self.subTest(path=path.name, forbidden=forbidden):
                    self.assertNotIn(forbidden, source)

    def test_auto_merge_uses_python_rest_api_without_gh_cli(self) -> None:
        self.assertIn("python3 .github/scripts/auto_merge.py", self.auto_merge_source)
        self.assertIn("GITHUB_TOKEN: ${{ github.token }}", self.auto_merge_source)
        self.assertNotIn("gh api", self.auto_merge_source)
        self.assertNotIn("gh pr merge", self.auto_merge_source)


if __name__ == "__main__":
    unittest.main(verbosity=2)
